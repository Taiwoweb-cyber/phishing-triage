import hashlib
from pathlib import Path

from phishing_triage.parser import parse_eml


def test_parse_phishing_email(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    assert "suspended" in email.subject
    assert email.from_address == "alerts@paypal-secure-login.tk"
    assert "security@paypal-verify.tk" in email.from_display
    assert email.reply_to == "recovery@phishmail.tk"
    assert email.return_path == "bounce@phishmail.tk"
    assert email.to == ["victim@example.com"]
    assert email.message_id == "<phish-001@paypal-secure-login.tk>"
    assert len(email.auth_headers) == 1
    assert "dmarc=fail" in email.auth_headers[0]
    assert "Your account has been suspended" in email.body_text
    assert "Verify your account" in email.body_html_text
    assert "<a href" not in email.body_html_text
    assert any(link.href == "http://paypal-verify.tk/login" for link in email.links)
    assert any(
        link.href == "http://paypal-verify.tk/login"
        and link.text == "https://www.paypal.com/signin"
        for link in email.links
    )
    assert email.has_password_form is True


def test_attachments_are_hashed_only(phishing_eml: Path):
    email = parse_eml(phishing_eml)
    assert len(email.attachments) == 1
    att = email.attachments[0]
    assert att.filename == "invoice.pdf.exe"
    assert att.content_type == "application/octet-stream"
    expected = hashlib.sha256(b"malicious-test-payload").hexdigest()
    assert att.sha256 == expected
    assert att.size_bytes == len(b"malicious-test-payload")
    assert not hasattr(att, "content")
    assert not hasattr(att, "data")


def test_parse_benign_email(benign_eml: Path):
    email = parse_eml(benign_eml)
    assert email.from_address == "alice@example.com"
    assert email.from_display == "Alice Example"
    assert email.subject == "Lunch tomorrow?"
    assert email.attachments == []
    assert email.links == []
    assert email.has_password_form is False
    assert "lunch tomorrow" in email.body_text


def test_parse_bad_charset_does_not_raise(tmp_path: Path):
    raw = (
        b"From: a@example.com\r\nSubject: test\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=\"x-unknown-charset\"\r\n\r\nhello \xff world"
    )
    path = tmp_path / "bad.eml"
    path.write_bytes(raw)
    email = parse_eml(path)
    assert "hello" in email.body_text
    assert "world" in email.body_text
