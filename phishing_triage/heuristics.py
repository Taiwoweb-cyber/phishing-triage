"""Deterministic baseline heuristics over headers, structure, links, and wording."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .detection_config import (
    DEFAULT_CONFIG_DIR,
    DetectionConfig,
    load_brand_config,
    load_detection_config,
)
from .detection_config import BrandConfig as _BrandConfig
from .detection_config import BrandEntry as _BrandEntry
from .ioc import find_domains, registered_domain, tld_parts
from .models import IOC, HeuristicFinding, IOCType, ParsedEmail, Verdict

BrandConfig = _BrandConfig
BrandEntry = _BrandEntry

DEFAULT_CONFIG = load_detection_config()
MALICIOUS_THRESHOLD = DEFAULT_CONFIG.malicious_threshold
SUSPICIOUS_THRESHOLD = DEFAULT_CONFIG.suspicious_threshold
INJECTION_FINDING_NAME = "prompt_injection_attempt"
INJECTION_POINTS = DEFAULT_CONFIG.weights[INJECTION_FINDING_NAME]
LOOKALIKE_FINDING_NAME = "lookalike_domain"
DISPLAY_IMPERSONATION_FINDING_NAME = "display_name_impersonation"
BRAND_HEURISTIC_POINTS = DEFAULT_CONFIG.weights[LOOKALIKE_FINDING_NAME]
DEFAULT_BRAND_CONFIG_PATH = DEFAULT_CONFIG_DIR / "brands.yaml"

# Compatibility exports derived from the bundled YAML defaults. Runtime
# heuristic logic reads from the resolved DetectionConfig instead.
DANGEROUS_EXTENSIONS = set(DEFAULT_CONFIG.dangerous_extensions)
ARCHIVE_EXTENSIONS = set(DEFAULT_CONFIG.archive_extensions)
SHORTENER_DOMAINS = set(DEFAULT_CONFIG.shortener_domains)
SUSPICIOUS_TLDS = set(DEFAULT_CONFIG.suspicious_tlds)
URGENCY_PHRASES = tuple(DEFAULT_CONFIG.urgency_phrases)
INJECTION_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE) for pattern in DEFAULT_CONFIG.injection_patterns
)
_DIGIT_SUBSTITUTIONS = dict(DEFAULT_CONFIG.digit_substitutions)
_LETTER_SUBSTITUTIONS = tuple(DEFAULT_CONFIG.letter_substitutions.items())
_DOUBLE_EXT_RE = re.compile(
    r"\.(?:"
    + "|".join(re.escape(prefix) for prefix in DEFAULT_CONFIG.double_extension_prefixes)
    + r")\.[a-z0-9]{2,4}$",
    re.IGNORECASE,
)


def _credential_pattern(config: DetectionConfig) -> re.Pattern[str] | None:
    if not config.credential_keywords:
        return None
    joined = "|".join(re.escape(keyword) for keyword in config.credential_keywords)
    return re.compile(rf"\b(?:{joined})\b", re.IGNORECASE)


CREDENTIAL_KEYWORDS = _credential_pattern(DEFAULT_CONFIG) or re.compile(r"$^")


def _double_extension_pattern(config: DetectionConfig) -> re.Pattern[str] | None:
    if not config.double_extension_prefixes:
        return None
    joined = "|".join(re.escape(prefix) for prefix in config.double_extension_prefixes)
    return re.compile(rf"\.(?:{joined})\.[a-z0-9]{{2,4}}$", re.IGNORECASE)


def _substitution_variants(
    token: str,
    config: DetectionConfig | None = None,
) -> set[str]:
    """Return normalized variants of token after leetspeak/confusable substitutions."""
    config = config or load_detection_config()
    variants = {token}
    for index, char in enumerate(token):
        replacements = config.digit_substitutions.get(char)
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
        for pattern, replacement in config.letter_substitutions.items():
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


def _is_trusted_mail_domain(host: str, config: DetectionConfig) -> bool:
    host = host.strip().strip(".").lower()
    if not host:
        return False
    return any(
        _domain_matches(host, domain)
        for domain in (*config.trusted_email_service_domains, *config.tracking_domains)
    )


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


def _is_reserved_or_allowlisted(host: str, config: DetectionConfig) -> bool:
    normalized = host.strip().strip(".").lower()
    if not normalized:
        return False
    registered = registered_domain(normalized)
    if not registered:
        # Reserved/demo TLDs are not in the bundled PSL snapshot; only exact names qualify.
        return normalized in {
            *config.allowlist_domains, *config.reserved_tlds
        }
    allowed_registered = {
        registered_domain(domain.strip().strip(".").lower()) or domain.strip(".").lower()
        for domain in config.allowlist_domains
    }
    if registered in allowed_registered:
        return True
    _, _, suffix = tld_parts(normalized)
    return suffix.lower() in config.reserved_tlds


def is_allowlisted_domain(host: str, config: DetectionConfig) -> bool:
    """Return True for configured allowlisted domains and reserved/documentation TLDs."""
    return _is_reserved_or_allowlisted(host, config)


def is_email_delivery_domain(host: str, config: DetectionConfig) -> bool:
    """Return True when host's registered domain is configured email-delivery infrastructure."""
    normalized = host.strip().strip(".").lower()
    if not normalized:
        return False
    registered = registered_domain(normalized)
    configured = {
        registered_domain(domain.strip().strip(".").lower())
        or domain.strip(".").lower()
        for domain in config.email_delivery_domains
    }
    if registered:
        return registered in configured
    return normalized in configured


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
    config: DetectionConfig | None = None,
) -> list[str]:
    """Return evidence for sender/URL domains imitating brands or common words.

    Real brand domains are never flagged. Reserved/allowlisted domains skip the
    brand-list (exact/edit-distance) check but still undergo substitution checks.
    """
    config = config or load_detection_config()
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
        if _is_trusted_mail_domain(host, config):
            continue
        reserved = _is_reserved_or_allowlisted(host, config)
        for token in _host_tokens(host):
            if len(token) < 3:
                continue
            variants = _substitution_variants(token, config)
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
    config: DetectionConfig | None = None,
) -> list[str]:
    """Return evidence when the From display name uses a brand outside its real domains."""
    config = config or load_detection_config()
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
        bare_spf = re.match(
            r"\s*(fail|softfail|permerror)\b", header, re.IGNORECASE
        )
        if bare_spf:
            found.setdefault("spf", bare_spf.group(1).lower())
    return found


def _domain_from_value(value: str) -> str:
    text = value.strip().strip("<>").strip(".")
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    return registered_domain(text) or text.lower()


def _authenticated_return_path(
    headers: list[str],
    from_domain: str,
    bounce_domain: str,
) -> bool:
    """True when authentication aligns the From and Return-Path domains.

    Accepts DKIM pass with a d= domain matching the From registered domain, or SPF pass
    for the Return-Path domain combined with DMARC pass.
    """
    dkim_domains: list[str] = []
    spf_domains: list[str] = []
    spf_pass = False
    dmarc_pass = False
    for header in headers:
        if re.search(r"\bdmarc\s*=\s*pass\b", header, re.IGNORECASE):
            dmarc_pass = True
        for segment in re.split(r";", header):
            if re.search(r"\bdkim\s*=\s*pass\b", segment, re.IGNORECASE):
                for match in re.finditer(
                    r"(?<![\w.])(?:header\.)?d\s*=\s*([A-Za-z0-9._-]+)",
                    segment,
                    re.IGNORECASE,
                ):
                    dkim_domains.append(_domain_from_value(match.group(1)))
            if re.search(r"\bspf\s*=\s*pass\b", segment, re.IGNORECASE):
                spf_pass = True
                match = re.search(
                    r"\b(?:smtp\.mailfrom|mailfrom)\s*=\s*<?([^>\s;]+)",
                    segment,
                    re.IGNORECASE,
                )
                if match:
                    spf_domains.append(_domain_from_value(match.group(1)))
        if re.match(r"\s*pass\b", header, re.IGNORECASE):
            spf_pass = True
            match = re.search(
                r"\b(?:smtp\.mailfrom|mailfrom)\s*=\s*<?([^>\s;]+)",
                header,
                re.IGNORECASE,
            )
            if match:
                spf_domains.append(_domain_from_value(match.group(1)))
            else:
                match = re.search(
                    r"\bdomain of\s+([A-Za-z0-9._@-]+)", header, re.IGNORECASE
                )
                if match:
                    spf_domains.append(_domain_from_value(match.group(1)))
    dkim_matches_from = any(domain == from_domain for domain in dkim_domains)
    spf_matches_bounce = not spf_domains or any(
        domain == bounce_domain for domain in spf_domains
    )
    return dkim_matches_from or (spf_pass and spf_matches_bounce and dmarc_pass)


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


def detect_prompt_injection(
    email: ParsedEmail,
    config: DetectionConfig | None = None,
) -> list[str]:
    """Return evidence snippets of text addressed to an AI/analyzer in the email.

    Scans subject, plain/HTML body text (which includes hidden CSS text), HTML comments,
    and attachment filenames. Matching text is never followed, only reported.
    """
    config = config or load_detection_config()
    patterns = [re.compile(pattern, re.IGNORECASE) for pattern in config.injection_patterns]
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
        for pattern in patterns:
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
    detection_config: DetectionConfig | None = None,
) -> list[HeuristicFinding]:
    """Run baseline heuristics and return weighted findings."""
    findings: list[HeuristicFinding] = []
    config = (
        detection_config
        if detection_config is not None
        else load_brand_config(brand_config_path)
    )
    weights = config.weights or DEFAULT_CONFIG.weights

    injection_evidence = detect_prompt_injection(email, config)
    if injection_evidence:
        _add(
            findings, INJECTION_FINDING_NAME, "high", int(weights[INJECTION_FINDING_NAME]),
            "Email contains text addressed to an AI or analyzer, a strong phishing indicator.",
            injection_evidence,
        )

    auth_failures = _auth_failures(email.auth_headers)
    impersonation_evidence = detect_display_name_impersonation(email, config)
    if not email.auth_headers:
        _add(
            findings, "missing_authentication_results", "low",
            int(weights["missing_authentication_results"]),
            "No Authentication-Results or Received-SPF headers were present.",
            ["No authentication headers found"],
        )
    if "dmarc" in auth_failures:
        _add(
            findings, "dmarc_fail", "high", int(weights["dmarc_fail"]),
            f"DMARC authentication failed (dmarc={auth_failures['dmarc']}).",
            [auth_failures["dmarc"]],
        )
    if "spf" in auth_failures:
        _add(
            findings, "spf_fail", "medium", int(weights["spf_fail"]),
            f"SPF authentication failed (spf={auth_failures['spf']}).",
            [auth_failures["spf"]],
        )
    if "dkim" in auth_failures:
        _add(
            findings, "dkim_fail", "low", int(weights["dkim_fail"]),
            f"DKIM authentication failed (dkim={auth_failures['dkim']}).",
            [auth_failures["dkim"]],
        )

    from_domain = registered_domain(email.from_address.rsplit("@", 1)[-1]) if "@" in email.from_address else ""
    if from_domain and email.reply_to and "@" in email.reply_to:
        reply_domain = registered_domain(email.reply_to.rsplit("@", 1)[-1])
        if reply_domain and reply_domain != from_domain:
            _add(
                findings, "reply_to_mismatch", "medium", int(weights["reply_to_mismatch"]),
                "Reply-To domain differs from the From domain.",
                [f"From: {email.from_address}", f"Reply-To: {email.reply_to}"],
            )
    if from_domain and email.return_path and "@" in email.return_path:
        bounce_domain = registered_domain(email.return_path.rsplit("@", 1)[-1])
        if bounce_domain and bounce_domain != from_domain:
            evidence = [
                f"From: {email.from_address}",
                f"Return-Path: {email.return_path}",
            ]
            authenticated_path = (
                not auth_failures
                and not impersonation_evidence
                and _authenticated_return_path(
                    email.auth_headers, from_domain, bounce_domain
                )
            )
            if authenticated_path:
                points = max(
                    0,
                    min(
                        3,
                        int(weights.get("return_path_mismatch_authenticated", 3)),
                    ),
                )
                _add(
                    findings,
                    "return_path_mismatch",
                    "low",
                    points,
                    "Return-Path domain differs from the From domain, but authentication "
                    "aligns with a bulk sender or newsletter pattern.",
                    evidence,
                )
            else:
                if impersonation_evidence:
                    evidence.append(
                        "Display name impersonates a brand, so authenticated bounce "
                        "suppression does not apply"
                    )
                _add(
                    findings,
                    "return_path_mismatch",
                    "medium",
                    int(weights["return_path_mismatch"]),
                    "Return-Path domain differs from the From domain.",
                    evidence,
                )

    if email.from_display:
        display_domains = find_domains(email.from_display)
        display_emails = re.findall(r"[\w.+-]+@(?:[\w-]+\.)+[A-Za-z]{2,24}", email.from_display)
        if display_emails:
            spoof_domain = display_emails[0].rsplit("@", 1)[-1].lower()
            if from_domain and registered_domain(spoof_domain) != from_domain:
                _add(
                    findings, "display_name_spoofing", "high",
                    int(weights["display_name_spoofing"]),
                    "Display name contains an email address from a different domain than the From address.",
                    [f"{email.from_display} <{email.from_address}>"],
                )
        elif (
            display_domains
            and from_domain
            and registered_domain(display_domains[0]) != from_domain
        ):
            _add(
                findings, "display_name_spoofing", "medium",
                int(weights["display_name_spoofing_domain"]),
                "Display name mentions a domain different from the From domain.",
                [f"{email.from_display} <{email.from_address}>"],
            )

    lookalike_evidence = detect_lookalike_domains(email, iocs, config)
    if lookalike_evidence:
        _add(
            findings, LOOKALIKE_FINDING_NAME, "high",
            int(weights[LOOKALIKE_FINDING_NAME]),
            "Sender or URL domain imitates a known brand or common word.",
            lookalike_evidence[:10],
        )
    if impersonation_evidence:
        _add(
            findings, DISPLAY_IMPERSONATION_FINDING_NAME, "high",
            int(weights[DISPLAY_IMPERSONATION_FINDING_NAME]),
            "From display name references a known brand but the sending domain is not "
            "one of that brand's real domains.",
            impersonation_evidence,
        )

    dangerous = []
    archives = []
    double_ext = []
    double_ext_pattern = _double_extension_pattern(config)
    for attachment in email.attachments:
        lower = attachment.filename.lower()
        ext = lower.rsplit(".", 1)[-1] if "." in lower else ""
        if ext in config.dangerous_extensions:
            dangerous.append(attachment.filename)
        if ext in config.archive_extensions:
            archives.append(attachment.filename)
        if double_ext_pattern is not None and double_ext_pattern.search(lower):
            double_ext.append(attachment.filename)
    if dangerous:
        _add(
            findings, "dangerous_attachment_type", "high",
            int(weights["dangerous_attachment_type"]),
            "Attachment has an executable or macro-enabled file type.", dangerous,
        )
    if double_ext:
        _add(
            findings, "double_extension_attachment", "high",
            int(weights["double_extension_attachment"]),
            "Attachment uses a double file extension to disguise its type.", double_ext,
        )
    if archives:
        _add(
            findings, "archive_attachment", "medium", int(weights["archive_attachment"]),
            "Attachment is a compressed archive that may hide payloads.", archives,
        )

    if email.has_password_form:
        _add(
            findings, "credential_form_in_body", "high",
            int(weights["credential_form_in_body"]),
            "HTML body contains a password input field, typical of credential harvesting.",
            ["HTML <input type=password> found"],
        )

    mismatches: list[str] = []
    for link in email.links:
        if not link.href.lower().startswith(("http://", "https://")) or not link.text:
            continue
        host = (urlparse(link.href).hostname or "").lower()
        if _is_trusted_mail_domain(host, config):
            continue
        href_domain = registered_domain(host)
        text_domains = find_domains(link.text)
        if href_domain and text_domains and registered_domain(text_domains[0]) != href_domain:
            mismatches.append(f"shown '{link.text[:100]}' -> {link.href}")
    if mismatches:
        _add(
            findings, "link_text_mismatch", "high", int(weights["link_text_mismatch"]),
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
    credential_pattern = _credential_pattern(config)
    for ioc in iocs:
        if ioc.type is not IOCType.URL:
            continue
        parsed = urlparse(ioc.value)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        trusted_host = _is_trusted_mail_domain(host, config)
        is_ip = bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host))
        if is_ip:
            ip_hosts.append(ioc.value)
        if "xn--" in host:
            punycode_hosts.append(ioc.value)
        reg = registered_domain(host)
        if reg in config.shortener_domains:
            shortener_urls.append(ioc.value)
        _, _, suffix = tld_parts(host)
        if suffix in config.suspicious_tlds:
            bad_tld_urls.append(ioc.value)
        if (
            not trusted_host
            and credential_pattern is not None
            and credential_pattern.search(parsed.path)
            and not (from_domain and reg == from_domain)
        ):
            credential_urls.append(ioc.value)
        if parsed.scheme.lower() == "http":
            http_urls.append(ioc.value)
        subdomain, _, _ = tld_parts(host)
        if len([label for label in subdomain.split(".") if label]) >= 3:
            deep_subdomain_urls.append(ioc.value)

    if ip_hosts:
        _add(findings, "ip_literal_url", "medium", int(weights["ip_literal_url"]), "URL uses a raw IP address instead of a domain name.", ip_hosts[:10])
    if punycode_hosts:
        _add(findings, "punycode_url", "medium", int(weights["punycode_url"]), "URL host uses punycode, which can disguise lookalike domains.", punycode_hosts[:10])
    if shortener_urls:
        _add(findings, "url_shortener", "medium", int(weights["url_shortener"]), "URL uses a link shortener that obscures the destination.", shortener_urls[:10])
    if bad_tld_urls:
        _add(findings, "suspicious_tld", "medium", int(weights["suspicious_tld"]), "URL uses a TLD frequently abused for phishing.", bad_tld_urls[:10])
    if credential_urls:
        _add(findings, "credential_keywords_in_url", "low", int(weights["credential_keywords_in_url"]), "URL contains credential or account-themed keywords.", credential_urls[:10])
    if http_urls:
        _add(findings, "insecure_http_url", "low", int(weights["insecure_http_url"]), "URL uses unencrypted HTTP.", http_urls[:10])
    if deep_subdomain_urls:
        _add(findings, "excessive_subdomains", "low", int(weights["excessive_subdomains"]), "URL host has an unusually deep subdomain chain.", deep_subdomain_urls[:10])

    haystack = f"{email.subject}\n{email.body_text}\n{email.body_html_text}".lower()
    matched = [phrase for phrase in config.urgency_phrases if phrase in haystack]
    if matched:
        multiple = len(matched) >= 3
        points = int(weights["social_engineering_language_multiple" if multiple else "social_engineering_language"])
        severity = "medium" if multiple else "low"
        _add(
            findings, "social_engineering_language", severity, points,
            "Message uses urgency, pressure, or account-related wording common in phishing.",
            matched[:10],
        )

    return findings


def score_findings(findings: list[HeuristicFinding]) -> int:
    """Sum heuristic points."""
    return sum(f.points for f in findings)


def heuristic_verdict(score: int, config: DetectionConfig | None = None) -> Verdict:
    """Map a raw score to a verdict using the configured thresholds."""
    config = config or load_detection_config()
    if score >= config.malicious_threshold:
        return Verdict.MALICIOUS
    if score >= config.suspicious_threshold:
        return Verdict.SUSPICIOUS
    return Verdict.LIKELY_SAFE


def deterministic_verdict(
    findings: list[HeuristicFinding],
    enrichments: list[Any] | None = None,
    *,
    score: int | None = None,
    config: DetectionConfig | None = None,
) -> Verdict:
    """Map evidence to a verdict with a margin against stacked weak signals.

    Weak findings and score-only enrichment signals can never reach SUSPICIOUS on
    points alone: SUSPICIOUS requires a high-severity finding, or a medium finding
    plus another independent signal. Hard threat-intelligence evidence forces
    MALICIOUS. Configured suspicious/malicious score thresholds still apply.
    """
    config = config or load_detection_config()
    assessed_enrichments = list(enrichments or [])
    heuristic_score = score_findings(findings) if score is None else int(score)
    enrichment_score = sum(int(getattr(e, "points", 0)) for e in assessed_enrichments)
    total_score = heuristic_score + enrichment_score
    if any(bool(getattr(e, "hard_evidence", False)) for e in assessed_enrichments):
        return Verdict.MALICIOUS

    positive_findings = [f for f in findings if int(f.points) > 0]
    has_high = any(f.severity == "high" for f in positive_findings)
    has_medium = any(f.severity == "medium" for f in positive_findings)
    has_additional_signal = len(positive_findings) >= 2 or any(
        int(getattr(e, "points", 0)) > 0 for e in assessed_enrichments
    )
    supported = has_high or (has_medium and has_additional_signal)
    if not supported:
        return Verdict.LIKELY_SAFE
    if total_score >= config.malicious_threshold:
        return Verdict.MALICIOUS
    if total_score >= config.suspicious_threshold:
        return Verdict.SUSPICIOUS
    return Verdict.LIKELY_SAFE
