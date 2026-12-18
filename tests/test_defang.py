from phishing_triage.defang import (
    defang_domain,
    defang_email,
    defang_indicator,
    defang_ip,
    defang_text,
    defang_url,
)


def test_defang_url_schemes():
    assert defang_url("https://evil.com/login") == "hxxps://evil[.]com/login"
    assert defang_url("http://evil.com") == "hxxp://evil[.]com"


def test_defang_primitives():
    assert defang_domain("evil.com") == "evil[.]com"
    assert defang_ip("203.0.113.10") == "203[.]0[.]113[.]10"
    assert defang_email("user@evil.com") == "user[@]evil[.]com"


def test_defang_indicator_dispatch():
    assert defang_indicator("url", "http://a.com/x") == "hxxp://a[.]com/x"
    assert defang_indicator("domain", "a.com") == "a[.]com"
    assert defang_indicator("ip", "8.8.8.8") == "8[.]8[.]8[.]8"
    assert defang_indicator("email", "a@b.com") == "a[@]b[.]com"


def test_defang_text_mixed_content():
    raw = (
        "Visit https://evil.com/a?x=1 or http://bad.net, email user@evil.com, "
        "IP 203.0.113.5, domain evil.org. Ignore 0.95 and version 1.2.3."
    )
    out = defang_text(raw)
    assert "hxxps://evil[.]com/a?x=1" in out
    assert "hxxp://bad[.]net" in out
    assert "user[@]evil[.]com" in out
    assert "203[.]0[.]113[.]5" in out
    assert "evil[.]org" in out
    assert "https://" not in out
    assert "evil.com" not in out
    assert "0.95" in out
    assert "1.2.3" in out


def test_defang_text_plain_sentence_unchanged():
    assert defang_text("No indicators here at all") == "No indicators here at all"
