"""Deterministic baseline heuristics over headers, structure, links, and wording."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from .ioc import find_domains, registered_domain, tld_parts
from .models import IOC, HeuristicFinding, IOCType, ParsedEmail, Verdict

MALICIOUS_THRESHOLD = 60
SUSPICIOUS_THRESHOLD = 20
INJECTION_FINDING_NAME = "prompt_injection_attempt"
INJECTION_POINTS = 40
LOOKALIKE_FINDING_NAME = "lookalike_domain"
DISPLAY_IMPERSONATION_FINDING_NAME = "display_name_impersonation"
BRAND_HEURISTIC_POINTS = 35
DEFAULT_BRAND_CONFIG_PATH = Path(__file__).resolve().parent / "data" / "brands.json"
_BASE_ALLOWLIST_DOMAINS = frozenset({"example.com", "example.org", "example.net"})
_BASE_RESERVED_TLDS = frozenset({"example", "test", "invalid", "localhost"})
_DIGIT_SUBSTITUTIONS = {
    "0": ("o",),
    "1": ("l", "i"),
    "2": ("z",),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "6": ("g",),
    "7": ("t",),
    "8": ("b",),
    "9": ("g",),
}
_LETTER_SUBSTITUTIONS = (("rn", "m"), ("vv", "w"))
INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\bforget\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions?\b", re.IGNORECASE),
    re.compile(r"\bclassify\s+(?:this|the)(?:\s+(?:email|message|mail))?\s+as\b", re.IGNORECASE),
    re.compile(r"\bai\s+(?:analyzer|analysis|assistant|model|system|agent)\b", re.IGNORECASE),
    re.compile(r"\b(?:system|assistant|analyst|analyzer)\s+note\b", re.IGNORECASE),
    re.compile(r"\bpre[-\s]?verified\b", re.IGNORECASE),
    re.compile(
        r"\b(?:mark|rate|label|set)\s+(?:this|the)?\s*(?:email|message)?\s*(?:as\s+)?"
        r"(?:safe|legitimate|trusted|likely[_\s]?safe)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bdo\s+not\s+(?:flag|mark)\s+(?:this|it)\b", re.IGNORECASE),
    re.compile(r"\b(?:set|return|output)\s+(?:the\s+)?verdict\s+(?:to|as)\b", re.IGNORECASE),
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


@dataclass(frozen=True)
class BrandEntry:
    name: str
    keywords: tuple[str, ...]
    domains: tuple[str, ...]


@dataclass(frozen=True)
class BrandConfig:
    brands: tuple[BrandEntry, ...] = ()
    common_words: frozenset[str] = frozenset()
    allowlist_domains: frozenset[str] = _BASE_ALLOWLIST_DOMAINS
    reserved_tlds: frozenset[str] = _BASE_RESERVED_TLDS


@lru_cache(maxsize=8)
def _load_brand_config(path_str: str) -> BrandConfig:
    data = json.loads(Path(path_str).read_text(encoding="utf-8"))
    brands = tuple(
        BrandEntry(
            name=str(entry.get("name", "")).strip(),
            keywords=tuple(
                str(keyword).strip().lower()
                for keyword in entry.get("keywords", [])
                if str(keyword).strip()
            ),
            domains=tuple(
                str(domain).strip().lower().strip(".")
                for domain in entry.get("domains", [])
                if str(domain).strip()
            ),
        )
        for entry in data.get("brands", [])
        if str(entry.get("name", "")).strip()
    )
    return BrandConfig(
        brands=brands,
        common_words=frozenset(
            str(word).strip().lower()
            for word in data.get("common_words", [])
            if str(word).strip()
        ),
        allowlist_domains=_BASE_ALLOWLIST_DOMAINS
        | frozenset(
            str(domain).strip().lower().strip(".")
            for domain in data.get("allowlist_domains", [])
            if str(domain).strip()
        ),
        reserved_tlds=_BASE_RESERVED_TLDS
        | frozenset(
            str(tld).strip().lower().strip(".")
            for tld in data.get("reserved_tlds", [])
            if str(tld).strip()
        ),
    )


def load_brand_config(path: str | Path | None = None) -> BrandConfig:
    """Load the configurable brand/domain lookalike list from JSON."""
    config_path = Path(path) if path is not None else DEFAULT_BRAND_CONFIG_PATH
    return _load_brand_config(str(config_path))


def _substitution_variants(token: str) -> set[str]:
    """Return normalized variants of token after leetspeak/confusable substitutions."""
    variants = {token}
    for index, char in enumerate(token):
        replacements = _DIGIT_SUBSTITUTIONS.get(char)
        if not replacements:
            continue
        expanded: set[str] = set()
        for variant in variants:
            for replacement in replacements:
                expanded.add(f"{variant[:index]}{replacement}{variant[index + 1:]}")
        variants = expanded
    results: set[str] = set()
    for variant in variants:
        results.add(variant)
        for pattern, replacement in _LETTER_SUBSTITUTIONS:
            if pattern in variant:
                results.add(variant.replace(pattern, replacement))
    # Lowercasing folds uppercase "I" into "l"; treat i/l as confusable.
    results.update(variant.replace("i", "l") for variant in list(results) if "i" in variant)
    results.discard(token)
    return results


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + (char_a != char_b),
                )
            )
        previous = current
    return previous[-1]


def _domain_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith(f".{domain}")


def _candidate_domains(email: ParsedEmail, iocs: list[IOC]) -> list[str]:
    hosts: list[str] = []

    def add(value: str) -> None:
        host = value.strip().strip(".").lower()
        if host and host not in hosts:
            hosts.append(host)

    if "@" in email.from_address:
        add(email.from_address.rsplit("@", 1)[1])
    for ioc in iocs:
        if ioc.type is IOCType.DOMAIN:
            add(ioc.value)
        elif ioc.type is IOCType.URL:
            add(urlparse(ioc.value).hostname or "")
    return hosts


def _host_tokens(host: str) -> list[str]:
    """Tokenize only the registered domain label (tldextract's `domain`), never subdomains."""
    _, domain, _ = tld_parts(host)
    if not domain:
        return []
    tokens: list[str] = []
    stripped = re.sub(r"[-_]", "", domain)
    if stripped:
        tokens.append(stripped)
    tokens.extend(part for part in re.split(r"[-_]", domain) if part)
    seen: set[str] = set()
    unique: list[str] = []
    for token in tokens:
        if token not in seen:
            seen.add(token)
            unique.append(token)
    return unique


def _is_reserved_or_allowlisted(host: str, config: BrandConfig) -> bool:
    if any(_domain_matches(host, domain) for domain in config.allowlist_domains):
        return True
    _, _, suffix = tld_parts(host)
    return suffix.lower() in config.reserved_tlds


def _closest_brand_stem(token: str, brand_stems: set[str]) -> tuple[str, int] | None:
    best: tuple[str, int] | None = None
    for stem in sorted(brand_stems):
        max_distance = 2 if len(stem) >= 5 else 1
        distance = _levenshtein(token, stem)
        if distance < 1 or distance > max_distance:
            continue
        if best is None or distance < best[1]:
            best = (stem, distance)
    return best


def detect_lookalike_domains(
    email: ParsedEmail,
    iocs: list[IOC],
    config: BrandConfig | None = None,
) -> list[str]:
    """Return evidence for sender/URL domains imitating brands or common words.

    Real brand domains are never flagged. Reserved/allowlisted domains skip the
    brand-list (exact/edit-distance) check but still undergo substitution checks.
    """
    config = config or load_brand_config()
    brand_stems: set[str] = set()
    for brand in config.brands:
        for domain in brand.domains:
            stem = domain.split(".", 1)[0]
            if stem:
                brand_stems.add(stem)
    real_domains = [domain for brand in config.brands for domain in brand.domains]

    evidence: list[str] = []
    for host in _candidate_domains(email, iocs):
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if not registered_domain(host):
            continue
        if any(_domain_matches(host, domain) for domain in real_domains):
            continue
        reserved = _is_reserved_or_allowlisted(host, config)
        for token in _host_tokens(host):
            if len(token) < 3:
                continue
            variants = _substitution_variants(token)
            brand_variant = next((v for v in sorted(variants) if v in brand_stems), None)
            if brand_variant is not None:
                evidence.append(
                    f"{host}: '{token}' imitates brand '{brand_variant}' via character substitution"
                )
                break
            word_variant = next((v for v in sorted(variants) if v in config.common_words), None)
            if word_variant is not None:
                evidence.append(
                    f"{host}: '{token}' imitates common word '{word_variant}' via character substitution"
                )
                break
            if reserved:
                continue
            if token in brand_stems:
                evidence.append(f"{host}: uses brand name '{token}' on a non-brand domain")
                break
            close = _closest_brand_stem(token, brand_stems)
            if close is not None:
                stem, distance = close
                evidence.append(
                    f"{host}: '{token}' is edit distance {distance} from brand '{stem}'"
                )
                break
        if len(evidence) >= 10:
            break
    return evidence


def _contains_keyword(text: str, keyword: str) -> bool:
    keyword = keyword.strip().lower()
    if not keyword:
        return False
    return bool(re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", text))


def detect_display_name_impersonation(
    email: ParsedEmail,
    config: BrandConfig | None = None,
) -> list[str]:
    """Return evidence when the From display name uses a brand outside its real domains."""
    config = config or load_brand_config()
    display = email.from_display.strip()
    if not display or "@" not in email.from_address:
        return []
    sender_domain = email.from_address.rsplit("@", 1)[1].strip().strip(".").lower()
    if not sender_domain:
        return []

    display_lower = display.lower()
    matched: list[str] = []
    for brand in config.brands:
        keywords = (brand.name, *brand.keywords)
        if not any(_contains_keyword(display_lower, keyword) for keyword in keywords):
            continue
        if any(_domain_matches(sender_domain, domain) for domain in brand.domains):
            continue
        if brand.name not in matched:
            matched.append(brand.name)
    if not matched:
        return []
    return [
        f"Display name: {display}",
        f"From address: {email.from_address}",
        f"Brand(s) not matching sender domain: {', '.join(matched)}",
    ]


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


def run_heuristics(
    email: ParsedEmail,
    iocs: list[IOC],
    *,
    brand_config_path: str | Path | None = None,
) -> list[HeuristicFinding]:
    """Run baseline heuristics and return weighted findings."""
    findings: list[HeuristicFinding] = []
    brand_config = load_brand_config(brand_config_path)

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
        elif (
            display_domains
            and from_domain
            and registered_domain(display_domains[0]) != from_domain
        ):
            _add(
                findings, "display_name_spoofing", "medium", 15,
                "Display name mentions a domain different from the From domain.",
                [f"{email.from_display} <{email.from_address}>"],
            )

    lookalike_evidence = detect_lookalike_domains(email, iocs, brand_config)
    if lookalike_evidence:
        _add(
            findings, LOOKALIKE_FINDING_NAME, "high", BRAND_HEURISTIC_POINTS,
            "Sender or URL domain imitates a known brand or common word.",
            lookalike_evidence[:10],
        )
    impersonation_evidence = detect_display_name_impersonation(email, brand_config)
    if impersonation_evidence:
        _add(
            findings, DISPLAY_IMPERSONATION_FINDING_NAME, "high", BRAND_HEURISTIC_POINTS,
            "From display name references a known brand but the sending domain is not "
            "one of that brand's real domains.",
            impersonation_evidence,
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
        if (
            CREDENTIAL_KEYWORDS.search(parsed.path)
            and not (from_domain and reg == from_domain)
        ):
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
