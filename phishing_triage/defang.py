"""Defanging helpers for safe display of indicators of compromise."""

from __future__ import annotations

import re

_SCHEME_RE = re.compile(r"^https?://", re.IGNORECASE)
_TOKEN_RE = re.compile(
    r"(?P<url>\bhttps?://[^\s<>\"')\]]+)"
    r"|(?P<email>\b[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,}\b)"
    r"|(?P<ipv4>\b(?:\d{1,3}\.){3}\d{1,3}\b)"
    r"|(?P<domain>\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b)"
)


def defang_url(url: str) -> str:
    """Defang a URL: hxxps://evil[.]com/path."""
    scheme = _SCHEME_RE.match(url)
    rest = url
    prefix = ""
    if scheme:
        prefix = "hxxps://" if scheme.group(0).lower().startswith("https") else "hxxp://"
        rest = url[scheme.end() :]
    return f"{prefix}{rest.replace('.', '[.]')}"


def defang_domain(domain: str) -> str:
    """Defang a domain name: evil[.]com."""
    return domain.replace(".", "[.]")


def defang_ip(ip: str) -> str:
    """Defang an IP address: 203[.]0[.]113[.]10."""
    return ip.replace(".", "[.]")


def defang_email(email: str) -> str:
    """Defang an email address: user[@]evil[.]com."""
    return email.replace("@", "[@]").replace(".", "[.]")


def defang_text(text: str) -> str:
    """Defang URLs, emails, IPv4 addresses, and domain-like tokens inside free text."""

    def _replace(match: re.Match[str]) -> str:
        if match.group("url") is not None:
            return defang_url(match.group("url"))
        if match.group("email") is not None:
            return defang_email(match.group("email"))
        if match.group("ipv4") is not None:
            return defang_ip(match.group("ipv4"))
        return defang_domain(match.group("domain"))

    return _TOKEN_RE.sub(_replace, text)


def defang_indicator(ioc_type: str, value: str) -> str:
    """Defang a single indicator according to its type."""
    if ioc_type == "url":
        return defang_url(value)
    if ioc_type == "email":
        return defang_email(value)
    if ioc_type == "ip":
        return defang_ip(value)
    if ioc_type == "domain":
        return defang_domain(value)
    return defang_text(value)
