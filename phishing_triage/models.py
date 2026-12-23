"""Data models shared across the triage pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class IOCType(str, Enum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    EMAIL = "email"


class Verdict(str, Enum):
    MALICIOUS = "MALICIOUS"
    SUSPICIOUS = "SUSPICIOUS"
    LIKELY_SAFE = "LIKELY_SAFE"


@dataclass
class IOC:
    """An indicator extracted from an email, kept in raw (un-defanged) form internally."""

    type: IOCType
    value: str
    sources: list[str] = field(default_factory=list)

    def add_source(self, source: str) -> None:
        if source not in self.sources:
            self.sources.append(source)


@dataclass
class Link:
    """An HTML link or anchor extracted from the email body."""

    href: str
    text: str
    source: str = "html"


@dataclass
class Attachment:
    """Attachment metadata. Only the hash and size are retained; content is never stored."""

    filename: str
    content_type: str
    size_bytes: int
    sha256: str


@dataclass
class ParsedEmail:
    """Structured view of an untrusted .eml file."""

    subject: str
    from_display: str
    from_address: str
    reply_to: str
    return_path: str
    to: list[str]
    date: str
    message_id: str
    auth_headers: list[str]
    received_headers: list[str]
    body_text: str
    body_html_text: str
    links: list[Link]
    has_password_form: bool
    attachments: list[Attachment]
    html_comments: list[str] = field(default_factory=list)


@dataclass
class HeuristicFinding:
    """A single heuristic signal with a weight and supporting evidence."""

    name: str
    severity: str
    points: int
    description: str
    evidence: list[str] = field(default_factory=list)
    id: str = ""


@dataclass
class EnrichmentResult:
    """Result of querying one threat-intelligence provider for one indicator."""

    provider: str
    indicator_type: str
    indicator: str
    status: str  # ok | not_found | skipped | error
    malicious: bool
    summary: str
    details: dict[str, Any] = field(default_factory=dict)
    id: str = ""
    points: int = 0
    hard_evidence: bool = False
    allowlisted: bool = False
    email_delivery: bool = False
    low_confidence: bool = False


@dataclass
class VerdictResult:
    """Final verdict with confidence and cited evidence IDs."""

    verdict: Verdict
    confidence: float
    rationale: str
    cited_evidence: list[str]
    llm_used: bool
    model: str | None = None
    provider: str | None = None
    guardrail_override: bool = False
    guardrail_reason: str | None = None
    llm_escalated: bool = False
    llm_note: str | None = None
