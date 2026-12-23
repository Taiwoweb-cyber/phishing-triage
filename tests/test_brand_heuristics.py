import json
from pathlib import Path

import pytest

from phishing_triage.detection_config import load_detection_config
from phishing_triage.heuristics import (
    DISPLAY_IMPERSONATION_FINDING_NAME,
    LOOKALIKE_FINDING_NAME,
    is_allowlisted_domain,
    load_brand_config,
    run_heuristics,
)
from phishing_triage.ioc import extract_iocs
from phishing_triage.models import IOC, IOCType, ParsedEmail
from phishing_triage.parser import parse_eml

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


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


def _finding(findings, name):
    return next((f for f in findings if f.name == name), None)


def test_default_brand_config_loads():
    config = load_brand_config()
    names = {brand.name for brand in config.brands}
    assert {"PayPal", "Microsoft", "Google", "Apple", "Amazon", "DHL"} <= names
    assert "Chase" in names
    paypal = next(b for b in config.brands if b.name == "PayPal")
    assert "paypal.com" in paypal.domains
    assert "company" in config.common_words


@pytest.mark.parametrize(
    ("domain", "expected_snippet"),
    [
        ("c0mpany-it.com", "company"),
        ("paypa1-support.com", "paypal"),
        ("rnicrosoft.com", "microsoft"),
        ("paypaI.com", "paypal"),
        ("g00gle-support.net", "google"),
        ("paypall.com", "paypal"),
        ("gogle.com", "google"),
    ],
)
def test_lookalike_sender_domain_flagged(domain, expected_snippet):
    email = _email(from_address=f"alerts@{domain}")
    findings = run_heuristics(email, [])
    finding = _finding(findings, LOOKALIKE_FINDING_NAME)
    assert finding is not None
    assert finding.severity == "high"
    assert finding.points > 0
    assert any(domain.lower() in item for item in finding.evidence)
    assert any(expected_snippet in item for item in finding.evidence)


@pytest.mark.parametrize(
    ("url", "expected_snippet"),
    [
        ("https://paypa1-support.com/login", "paypal"),
        ("http://c0mpany-it.com/verify", "company"),
    ],
)
def test_lookalike_url_domain_flagged(url, expected_snippet):
    email = _email(from_address="alice@example.com")
    iocs = [IOC(IOCType.URL, url, ["body_text"])]
    findings = run_heuristics(email, iocs)
    finding = _finding(findings, LOOKALIKE_FINDING_NAME)
    assert finding is not None
    assert finding.severity == "high"
    assert any(expected_snippet in item for item in finding.evidence)


def test_domain_ioc_lookalike_flagged():
    email = _email(from_address="alice@example.com")
    iocs = [IOC(IOCType.DOMAIN, "c0mpany-it.com", ["body_text"])]
    findings = run_heuristics(email, iocs)
    assert _finding(findings, LOOKALIKE_FINDING_NAME) is not None


@pytest.mark.parametrize(
    "subdomain",
    ["apply", "mail", "email", "news", "clicks", "paypa1-support", "c0mpany-it", "g00gle"],
)
def test_subdomain_labels_are_never_matched(subdomain):
    domain = f"{subdomain}.example.com"
    email = _email(from_address=f"alerts@{domain}")
    url = f"https://{domain}/verify"
    iocs = [IOC(IOCType.URL, url, ["body_text"]), IOC(IOCType.DOMAIN, domain, ["header:from"])]
    findings = run_heuristics(email, iocs)
    assert _finding(findings, LOOKALIKE_FINDING_NAME) is None


def test_real_domains_never_flagged():
    email = _email(
        from_display="PayPal",
        from_address="service@paypal.com",
        reply_to="service@paypal.com",
    )
    iocs = [
        IOC(IOCType.DOMAIN, "www.paypal.com", ["url_host:https://www.paypal.com/signin"]),
        IOC(IOCType.URL, "https://www.paypal.com/signin", ["body_text"]),
        IOC(IOCType.DOMAIN, "paypal.com", ["header:from"]),
    ]
    findings = run_heuristics(email, iocs)
    assert _finding(findings, LOOKALIKE_FINDING_NAME) is None
    assert _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME) is None

    bank_email = _email(from_display="Chase Bank", from_address="alerts@chase.com")
    bank_findings = run_heuristics(bank_email, [IOC(IOCType.DOMAIN, "chase.com", ["header:from"])])
    assert _finding(bank_findings, LOOKALIKE_FINDING_NAME) is None
    assert _finding(bank_findings, DISPLAY_IMPERSONATION_FINDING_NAME) is None


def test_benign_samples_stay_clean(benign_eml: Path):
    for path in (benign_eml, SAMPLES / "sample_benign.eml"):
        email = parse_eml(path)
        findings = run_heuristics(email, extract_iocs(email))
        assert findings == []
        assert _finding(findings, LOOKALIKE_FINDING_NAME) is None
        assert _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME) is None


def test_reserved_domain_skips_brand_list_but_not_substitutions(tmp_path: Path):
    config_path = tmp_path / "allowlist_brands.json"
    config_path.write_text(
        json.dumps(
            {
                "brands": [
                    {"name": "Google", "keywords": ["google"], "domains": ["google.com"]},
                ],
                "common_words": ["company"],
                "allowlist_domains": ["gogle.com", "g00gle.com", "google.net"],
            }
        ),
        encoding="utf-8",
    )

    # Edit-distance and exact brand-list matches are skipped on allowlisted/reserved domains.
    for address in ("x@gogle.com", "x@google.net", "x@gogle.example.com", "x@paypal.example.com"):
        findings = run_heuristics(
            _email(from_address=address), [], brand_config_path=config_path
        )
        assert _finding(findings, LOOKALIKE_FINDING_NAME) is None, address

    # Digit/letter substitution lookalikes still fire on allowlisted domains.
    for address in ("x@g00gle.com", "x@g00gle.example.com"):
        findings = run_heuristics(
            _email(from_address=address), [], brand_config_path=config_path
        )
        if "g00gle.example.com" in address:
            # Subdomain labels are never matched (registered label is "example").
            assert _finding(findings, LOOKALIKE_FINDING_NAME) is None, address
        else:
            assert _finding(findings, LOOKALIKE_FINDING_NAME) is not None, address


def test_display_name_impersonation_flagged():
    email = _email(
        from_display="Microsoft Support",
        from_address="help@microsoft-support.tk",
    )
    findings = run_heuristics(email, [])
    finding = _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME)
    assert finding is not None
    assert finding.severity == "high"
    assert finding.points > 0
    assert any("Microsoft" in item for item in finding.evidence)
    assert any("microsoft-support.tk" in item for item in finding.evidence)


def test_display_name_brand_on_non_brand_domain_flagged():
    email = _email(from_display="PayPal Billing", from_address="billing@totally-unrelated.net")
    findings = run_heuristics(email, [])
    finding = _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME)
    assert finding is not None
    assert finding.severity == "high"
    assert any("PayPal" in item for item in finding.evidence)


def test_allowlisted_brand_lookalike_sender_still_flagged():
    config = load_detection_config()
    assert is_allowlisted_domain("paypal.com", config) is True
    email = _email(from_address="alerts@paypa1.com")
    findings = run_heuristics(email, [])
    finding = _finding(findings, LOOKALIKE_FINDING_NAME)
    assert finding is not None
    assert finding.severity == "high"
    assert any("paypa1.com" in item.lower() for item in finding.evidence)
    assert any("paypal" in item.lower() for item in finding.evidence)


def test_allowlisted_brand_display_name_on_unrelated_domain_still_flagged():
    config = load_detection_config()
    assert is_allowlisted_domain("paypal.com", config) is True
    email = _email(from_display="PayPal", from_address="billing@unrelated-mailer.com")
    findings = run_heuristics(email, [])
    finding = _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME)
    assert finding is not None
    assert finding.severity == "high"
    assert any("PayPal" in item for item in finding.evidence)
    assert any("unrelated-mailer.com" in item for item in finding.evidence)


def test_phishing_sample_flags_brand_impersonation(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    findings = run_heuristics(email, extract_iocs(email))
    assert _finding(findings, LOOKALIKE_FINDING_NAME) is not None
    assert _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME) is not None


def test_custom_brand_config_is_configurable(tmp_path: Path):
    config_path = tmp_path / "custom_brands.json"
    config_path.write_text(
        json.dumps(
            {
                "brands": [
                    {"name": "Acme", "keywords": ["acme"], "domains": ["acme.com"]},
                ],
                "common_words": ["widget"],
            }
        ),
        encoding="utf-8",
    )
    config = load_brand_config(config_path)
    assert [brand.name for brand in config.brands] == ["Acme"]

    email = _email(from_display="Acme Billing", from_address="billing@acme-support.net")
    findings = run_heuristics(email, [], brand_config_path=config_path)
    lookalike = _finding(findings, LOOKALIKE_FINDING_NAME)
    impersonation = _finding(findings, DISPLAY_IMPERSONATION_FINDING_NAME)
    assert lookalike is not None and any("acme" in item for item in lookalike.evidence)
    assert impersonation is not None and any("Acme" in item for item in impersonation.evidence)

    common_word_email = _email(from_address="x@w1dget.net")
    word_findings = run_heuristics(common_word_email, [], brand_config_path=config_path)
    word_lookalike = _finding(word_findings, LOOKALIKE_FINDING_NAME)
    assert word_lookalike is not None
    assert any("widget" in item for item in word_lookalike.evidence)

    real_email = _email(from_display="Acme", from_address="service@acme.com")
    real_findings = run_heuristics(
        real_email, [IOC(IOCType.DOMAIN, "acme.com", ["header:from"])], brand_config_path=config_path
    )
    assert _finding(real_findings, LOOKALIKE_FINDING_NAME) is None
    assert _finding(real_findings, DISPLAY_IMPERSONATION_FINDING_NAME) is None
