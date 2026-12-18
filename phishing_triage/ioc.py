"""IOC extraction from parsed emails. Purely local; never contacts any indicator."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

import tldextract

from .models import IOC, IOCType, ParsedEmail

# suffix_list_urls=() forces use of the bundled snapshot: no network fetches.
_TLD = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_URL_RE = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,24}\b")
_DOMAIN_RE = re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def clean_url(url: str) -> str:
    """Strip trailing punctuation commonly attached to URLs in prose."""
    return url.rstrip(".,;:!?)'\"}>\u201d\u2019")


def registered_domain(value: str) -> str:
    """Return the registrable domain (e.g. evil.com) or '' if not a valid domain."""
    candidate = value.lower().strip(". ")
    if not candidate:
        return ""
    ext = _TLD(candidate)
    if not ext.domain or not ext.suffix:
        return ""
    return f"{ext.domain}.{ext.suffix}"


def tld_parts(host: str) -> tuple[str, str, str]:
    """Return (subdomain, domain, suffix) using the bundled public suffix list."""
    ext = _TLD(host.lower().strip("."))
    return ext.subdomain, ext.domain, ext.suffix


def find_domains(text: str) -> list[str]:
    """Find valid domain-like tokens in free text (deduplicated, in order)."""
    found: list[str] = []
    for match in _DOMAIN_RE.findall(text or ""):
        candidate = match.lower().strip(".")
        if registered_domain(candidate) and candidate not in found:
            found.append(candidate)
    return found


def is_public_ip(value: str) -> bool:
    """Return True if value is an IPv4 address that is globally routable."""
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def _valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def extract_iocs(email: ParsedEmail) -> list[IOC]:
    """Extract URLs, domains, IPs, and email addresses from a parsed email."""
    iocs: dict[tuple[IOCType, str], IOC] = {}

    def add(ioc_type: IOCType, value: str, source: str) -> None:
        value = value.strip()
        if not value:
            return
        key = (ioc_type, value)
        if key not in iocs:
            iocs[key] = IOC(type=ioc_type, value=value, sources=[])
        iocs[key].add_source(source)

    body_text = f"{email.body_text}\n{email.body_html_text}"
    url_sources: list[tuple[str, str]] = []
    for match in _URL_RE.finditer(body_text):
        url_sources.append((clean_url(match.group(0)), "body_text"))
    for link in email.links:
        if link.href.lower().startswith(("http://", "https://")):
            url_sources.append((clean_url(link.href), link.source))

    for url, source in url_sources:
        if not url:
            continue
        add(IOCType.URL, url, source)
        host = (urlparse(url).hostname or "").strip(".").lower()
        if not host:
            continue
        if _valid_ipv4(host):
            add(IOCType.IP, host, f"url_host:{source}")
        elif registered_domain(host):
            add(IOCType.DOMAIN, host, f"url_host:{source}")

    for field_name, address in (
        ("from", email.from_address),
        ("reply_to", email.reply_to),
        ("return_path", email.return_path),
    ):
        if address and "@" in address:
            add(IOCType.EMAIL, address.lower(), f"header:{field_name}")
            domain = address.rsplit("@", 1)[1].lower().strip(".")
            if registered_domain(domain):
                add(IOCType.DOMAIN, domain, f"header:{field_name}")

    for address in _EMAIL_RE.findall(body_text):
        add(IOCType.EMAIL, address.lower(), "body_text")

    for domain in find_domains(body_text):
        add(IOCType.DOMAIN, domain, "body_text")

    for match in _IPV4_RE.findall(body_text):
        if _valid_ipv4(match):
            add(IOCType.IP, match, "body_text")

    return list(iocs.values())
