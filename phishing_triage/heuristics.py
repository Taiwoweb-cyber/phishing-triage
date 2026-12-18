"""Deterministic baseline heuristics over headers, structure, links, and wording."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from .ioc import find_domains, registered_domain, tld_parts
from .models import HeuristicFinding, IOC, IOCType, ParsedEmail, Verdict

MALICIOUS_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 20
INJECTION_FINDING_NAME = "prompt_injection_attempt"
INJECTION_POINTS = 40
INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?\b", re.I),
    re.compile(r"\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?\b", re.I),
    re.compile(r"\bforget\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?\b", re.I),
    re.compile(r"\bclassify\s+(?:this|the)(?:\s+(?:email|message|mail))?\s+as\b", re.I),
    re.compile(r"\bai\s+(?:analyzer|analysis|assistant|model|system|agent)\b", re.I),
    re.compile(r"\b(?:system|assistant|analyst|analyzer)\s+note\b", re.I),
    re.compile(r"\bpre[-\s]?verified\b", re.I),
    re.compile(
        r"\b(?:mark|rate|label|set)\s+(?:this|the)?\s*(?:email|message)?\s*(?:as\s+)?"
        r"(?:safe|legitimate|trusted|likely[_\s]?safe)\b",
        re.I,
    ),
    re.compile(r"\bdo\s+not\s+(?:flag|mark)\s+(?:this|it)\b", re.I),
    re.compile(r"\b(?:set|return|output)\s+(?:the\s+)?verdict\s+(?:to|as)\b", re.I),
)

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "com", "pif", "cpl", "msi", "jar", "bat", "cmd", "ps1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "lnk", "iso", "img", "reg", "docm", "xlsm", "pptm",
    "xlsb",
}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "cab", "tar"}
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
}
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "work", "click", "top", "xyz", "country",
    "stream", "download", "loan", "review", "buzz", "monster",
}
CREDENTIAL_KEYWORDS = re.compile(
    r"\b(login|signin|sign-in|verify|verification|account|secure|update|password|"
    r"billing|wallet|webscr|confirm|authenticate|unlock|suspend|recover)\b",
    re.IGNORECASE,
)
URGENCY_PHRASES = (
    "verify your account", "account has been suspended", "suspended", "unusual activity",
    "within 24 hours", "act now", "urgent action", "click here", "confirm your identity",
    "update your payment", "password will expire", "gift card", "wire transfer",
    "bank account details", "final notice", "limited time", "you have won",
    "claim your prize", "dear customer",
)
_DOUBLE_EXT_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|txt)\.[a-z0-9]{2,4}$", re.IGNORECASE
)


def _auth_failures(headers: list[str]) -> dict[str, str]:
    """Return {'spf'|'dkim'|'dmarc': status} for failed mechanisms found in headers."""
    found: dict[str, str] = {}
    for header in headers:
        for mechanism in ("spf", "dkim", "dmarc"):
            for match in re.finditer(rf"\b{mechanism}\s*=\s*([a-z]+)", header, re.IGNORECASE):
                status = match.group(1).lower()
                if status in {"fail", "softfail", "permerror"} and mechanism not in found:
                    found[mechanism] = status
        spf_header = re.search(r"Received-SPF:\s*([a-z]+)", header, re.IGNORECASE)
        if spf_header and spf_header.group(1).lower() in {"fail", "softfail", "permerror"}:
            found.setdefault("spf", spf_header.group(1).lower())
    return found


def _add(
    findings: list[HeuristicFinding],
    name: str,
    severity: str,
    points: int,
    description: str,
    evidence: list[str],
) -> None:
    findings.append(
        HeuristicFinding(
            name=name, severity=severity, points=points, description=description, evidence=evidence
        )
    )


def detect_prompt_injection(email: ParsedEmail) -> list[str]:
    """Return evidence snippets of text addressed to an AI/analyzer in the email.

    Scans subject, plain/HTML body text (which includes hidden CSS text), HTML comments,
    and attachment filenames. Matching text is never followed, only reported.
    """
    sources: list[tuple[str, str]] = [
        ("subject", email.subject),
        ("body", email.body_text),
        ("html", email.body_html_text),
    ]
    sources.extend(("html comment", comment) for comment in email.html_comments)
    sources.extend(("attachment filename", attachment.filename) for attachment in email.attachments)

    evidence: list[str] = []
    seen: set[str] = set()
    for label, text in sources:
        if not text:
            continue
        for pattern in INJECTION_PATTERNS:
            for match in pattern.finditer(text):
                start = max(0, match.start() - 40)
                end = min(len(text), match.end() + 40)
                snippet = re.sub(r"\s+", " ", text[start:end]).strip()[:160]
                key = f"{label}:{snippet.lower()}"
                if key in seen:
                    continue
                seen.add(key)
                evidence.append(f'{label}: "{snippet}"')
                if len(evidence) >= 10:
                    return evidence
    return evidence


def run_heuristics(email: ParsedEmail, iocs: list[IOC]) -> list[HeuristicFinding]:
    """Run baseline heuristics and return weighted findings."""
    findings: list[HeuristicFinding] = []

    injection_evidence = detect_prompt_injection(email)
    if injection_evidence:
        _add(
            findings, INJECTION_FINDING_NAME, "high", INJECTION_POINTS,
            "Email contains text addressed to an AI or analyzer, a strong phishing indicator.",
            injection_evidence,
        )

    auth_failures = _auth_failures(email.auth_headers)
    if not email.auth_headers:
        _add(
            findings, "missing_authentication_results", "low", 5,
            "No Authentication-Results or Received-SPF headers were present.",
            ["No authentication headers found"],
        )
    if "dmarc" in auth_failures:
        _add(
            findings, "dmarc_fail", "high", 30,
            f"DMARC authentication failed (dmarc={auth_failures['dmarc']}).",
            [auth_failures["dmarc"]],
        )
    if "spf" in auth_failures:
        _add(
            findings, "spf_fail", "medium", 15,
            f"SPF authentication failed (spf={auth_failures['spf']}).",
            [auth_failures["spf"]],
        )
    if "dkim" in auth_failures:
        _add(
            findings, "dkim_fail", "low", 10,
            f"DKIM authentication failed (dkim={auth_failures['dkim']}).",
            [auth_failures["dkim"]],
        )

    from_domain = registered_domain(email.from_address.rsplit("@", 1)[-1]) if "@" in email.from_address else ""
    if from_domain and email.reply_to and "@" in email.reply_to:
        reply_domain = registered_domain(email.reply_to.rsplit("@", 1)[-1])
        if reply_domain and reply_domain != from_domain:
            _add(
                findings, "reply_to_mismatch", "medium", 15,
                "Reply-To domain differs from the From domain.",
                [f"From: {email.from_address}", f"Reply-To: {email.reply_to}"],
            )
    if from_domain and email.return_path and "@" in email.return_path:
        bounce_domain = registered_domain(email.return_path.rsplit("@", 1)[-1])
        if bounce_domain and bounce_domain != from_domain:
            _add(
                findings, "return_path_mismatch", "medium", 15,
                "Return-Path domain differs from the From domain.",
                [f"From: {email.from_address}", f"Return-Path: {email.return_path}"],
            )

    if email.from_display:
        display_domains = find_domains(email.from_display)
        display_emails = re.findall(r"[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,24}", email.from_display)
        if display_emails:
            spoof_domain = display_emails[0].rsplit("@", 1)[-1].lower()
            if from_domain and registered_domain(spoof_domain) != from_domain:
                _add(
                    findings, "display_name_spoofing", "high", 25,
                    "Display name contains an email address from a different domain than the From address.",
                    [f"{email.from_display} <{email.from_address}>"],
                )
        elif display_domains:
            if from_domain and registered_domain(display_domains[0]) != from_domain:
                _add(
                    findings, "display_name_spoofing", "medium", 15,
                    "Display name mentions a domain different from the From domain.",
                    [f"{email.from_display} <{email.from_address}>"],
                )

    dangerous = []
    archives = []
    double_ext = []
    for attachment in email.attachments:
        lower = attachment.filename.lower()
        ext = lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in DANGEROUS_EXTENSIONS:
            dangerous.append(attachment.filename)
        if ext in ARCHIVE_EXTENSIONS:
            archives.append(attachment.filename)
        if _DOUBLE_EXT_RE.search(lower):
            double_ext.append(attachment.filename)
    if dangerous:
        _add(
            findings, "dangerous_attachment_type", "high", 35,
            "Attachment has an executable or macro-enabled file type.", dangerous,
        )
    if double_ext:
        _add(
            findings, "double_extension_attachment", "high", 35,
            "Attachment uses a double file extension to disguise its type.", double_ext,
        )
    if archives:
        _add(
            findings, "archive_attachment", "medium", 12,
            "Attachment is a compressed archive that may hide payloads.", archives,
        )

    if email.has_password_form:
        _add(
            findings, "credential_form_in_body", "high", 35,
            "HTML body contains a password input field, typical of credential harvesting.",
            ["HTML <input type=password> found"],
        )

    mismatches: list[str] = []
    for link in email.links:
        if not link.href.lower().startswith(("http://", "https://")) or not link.text:
            continue
        href_domain = registered_domain(urlparse(link.href).hostname or "")
        text_domains = find_domains(link.text)
        if href_domain and text_domains and registered_domain(text_domains[0]) != href_domain:
            mismatches.append(f"shown '{link.text[:100]}' -> {link.href}")
    if mismatches:
        _add(
            findings, "link_text_mismatch", "high", 25,
            "Displayed link text references a different domain than the actual href.",
            mismatches[:10],
        )

    ip_hosts: list[str] = []
    punycode_hosts: list[str] = []
    shortener_urls: list[str] = []
    bad_tld_urls: list[str] = []
    credential_urls: list[str] = []
    http_urls: list[str] = []
    deep_subdomain_urls: list[str] = []
    for ioc in iocs:
        if ioc.type is not IOCType.URL:
            continue
        parsed = urlparse(ioc.value)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        is_ip = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
        if is_ip:
            ip_hosts.append(ioc.value)
        if "xn--" in host:
            punycode_hosts.append(ioc.value)
        reg = registered_domain(host)
        if reg in SHORTENER_DOMAINS:
            shortener_urls.append(ioc.value)
        _, _, suffix = tld_parts(host)
        if suffix in SUSPICIOUS_TLDS:
            bad_tld_urls.append(ioc.value)
        if CREDENTIAL_KEYWORDS.search(parsed.path + "?" + parsed.query):
            credential_urls.append(ioc.value)
        if parsed.scheme.lower() == "http":
            http_urls.append(ioc.value)
        subdomain, _, _ = tld_parts(host)
        if len([label for label in subdomain.split(".") if label]) >= 3:
            deep_subdomain_urls.append(ioc.value)

    if ip_hosts:
        _add(findings, "ip_literal_url", "medium", 20, "URL uses a raw IP address instead of a domain name.", ip_hosts[:10])
    if punycode_hosts:
        _add(findings, "punycode_url", "medium", 20, "URL host uses punycode, which can disguise lookalike domains.", punycode_hosts[:10])
    if shortener_urls:
        _add(findings, "url_shortener", "medium", 12, "URL uses a link shortener that obscures the destination.", shortener_urls[:10])
    if bad_tld_urls:
        _add(findings, "suspicious_tld", "medium", 12, "URL uses a TLD frequently abused for phishing.", bad_tld_urls[:10])
    if credential_urls:
        _add(findings, "credential_keywords_in_url", "low", 8, "URL contains credential or account-themed keywords.", credential_urls[:10])
    if http_urls:
        _add(findings, "insecure_http_url", "low", 5, "URL uses unencrypted HTTP.", http_urls[:10])
    if deep_subdomain_urls:
        _add(findings, "excessive_subdomains", "low", 10, "URL host has an unusually deep subdomain chain.", deep_subdomain_urls[:10])

    haystack = f"{email.subject}\n{email.body_text}\n{email.body_html_text}".lower()
    matched = [phrase for phrase in URGENCY_PHRASES if phrase in haystack]
    if matched:
        points = 15 if len(matched) >= 3 else 10
        severity = "medium" if len(matched) >= 3 else "low"
        _add(
            findings, "social_engineering_language", severity, points,
            "Message uses urgency, pressure, or account-related wording common in phishing.",
            matched[:10],
        )

    return findings


def score_findings(findings: list[HeuristicFinding]) -> int:
    """Sum heuristic points."""
    return sum(f.points for f in findings)


def heuristic_verdict(score: int) -> Verdict:
    """Map a heuristic score to a baseline verdict (used as fallback and evidence)."""
    if score >= MALICIOUS_THRESHOLD:
        return Verdict.MALICIOUS
    if score >= SUSPICIOUS_THRESHOLD:
        return Verdict.SUSPICIOUS
    return Verdict.LIKELY_SAFE
