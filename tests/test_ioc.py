from pathlib import Path

from phishing_triage.ioc import (
    clean_url,
    extract_iocs,
    find_domains,
    is_public_ip,
    registered_domain,
    tld_parts,
)
from phishing_triage.models import IOCType
from phishing_triage.parser import parse_eml


def test_clean_url_trims_trailing_punctuation():
    assert clean_url("http://evil.com/x).") == "http://evil.com/x"
    assert clean_url("https://evil.com/a,") == "https://evil.com/a"


def test_registered_domain_and_tld_parts():
    assert registered_domain("mail.evil.co.uk") == "evil.co.uk"
    assert registered_domain("not a domain") == ""
    assert registered_domain("localhost") == ""
    sub, domain, suffix = tld_parts("a.b.example.com")
    assert (sub, domain, suffix) == ("a.b", "example", "com")


def test_find_domains_filters_non_domains():
    text = "See example.com, e.g. foo and version 1.2.3 and sub.evil.org."
    domains = find_domains(text)
    assert "example.com" in domains
    assert "sub.evil.org" in domains
    assert "e.g" not in domains
    assert "1.2.3" not in domains


def test_is_public_ip():
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("192.168.1.10") is False
    assert is_public_ip("203.0.113.10") is False
    assert is_public_ip("not-an-ip") is False


def test_extract_iocs_from_phishing_email(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    iocs = extract_iocs(email)
    by_type: dict[IOCType, set[str]] = {}
    for ioc in iocs:
        by_type.setdefault(ioc.type, set()).add(ioc.value)

    assert "http://203.0.113.10/login/verify?account=confirm" in by_type[IOCType.URL]
    assert "http://paypal-verify.tk/login" in by_type[IOCType.URL]
    assert "http://203.0.113.10/login" in by_type[IOCType.URL]
    assert "203.0.113.10" in by_type[IOCType.IP]
    assert "paypal-verify.tk" in by_type[IOCType.DOMAIN]
    assert "phishmail.tk" in by_type[IOCType.DOMAIN]
    assert "paypal-secure-login.tk" in by_type[IOCType.DOMAIN]
    assert "support@phishmail.tk" in by_type[IOCType.EMAIL]
    assert "recovery@phishmail.tk" in by_type[IOCType.EMAIL]
    assert "bounce@phishmail.tk" in by_type[IOCType.EMAIL]
    assert by_type[IOCType.EMAIL].isdisjoint({"victim@example.com"})


def test_iocs_are_deduplicated_with_sources(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    iocs = extract_iocs(email)
    keys = [(ioc.type, ioc.value) for ioc in iocs]
    assert len(keys) == len(set(keys))
    domain = next(i for i in iocs if i.value == "paypal-verify.tk")
    assert len(domain.sources) >= 1


def test_extract_iocs_benign(benign_eml: Path):
    email = parse_eml(benign_eml)
    iocs = extract_iocs(email)
    assert not any(ioc.type is IOCType.URL for ioc in iocs)
    assert any(ioc.value == "alice@example.com" for ioc in iocs)
    assert any(ioc.value == "example.com" for ioc in iocs)
