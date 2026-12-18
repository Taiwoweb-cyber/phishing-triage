"""Offline .eml parser. Never opens URLs, renders HTML, or executes attachment content."""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path

from bs4 import BeautifulSoup, Comment

from .models import Attachment, Link, ParsedEmail

MAX_HTML_PARSE_CHARS = 500_000
MAX_BODY_STORE_CHARS = 200_000
MAX_RECEIVED_HEADERS = 20
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize(value: str) -> str:
    """Strip control characters from untrusted header or filename strings."""
    return _CONTROL_RE.sub("", value).strip()


def _part_text(part: Message) -> str:
    """Decode a text/* MIME part leniently, never raising on bad charsets."""
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    if isinstance(payload, str):
        return payload
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _part_bytes(part: Message) -> bytes:
    """Return decoded part bytes for hashing only."""
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw.encode("utf-8", errors="replace") if isinstance(raw, str) else b""
    if isinstance(payload, str):
        return payload.encode("utf-8", errors="replace")
    return payload


def _extract_html(html: str) -> tuple[str, list[Link], bool, list[str]]:
    """Convert HTML to plain text and extract links, comments, and password forms.

    Static parsing only: nothing is rendered, executed, or fetched.
    """
    soup = BeautifulSoup(html[:MAX_HTML_PARSE_CHARS], "html.parser")
    links: list[Link] = []
    for tag in soup.find_all(["a", "area"], href=True):
        href = _sanitize(str(tag.get("href", "")))
        if href:
            text = tag.get_text(" ", strip=True)[:300]
            links.append(Link(href=href, text=text, source="html"))
    for tag in soup.find_all("img", src=True):
        src = _sanitize(str(tag.get("src", "")))
        if src:
            links.append(Link(href=src, text="[img]", source="html_img"))
    for tag in soup.find_all("form", action=True):
        action = _sanitize(str(tag.get("action", "")))
        if action:
            links.append(Link(href=action, text="[form]", source="html_form"))
    comments = [
        _sanitize(str(node))
        for node in soup.find_all(string=lambda text: isinstance(text, Comment))
        if str(node).strip()
    ]
    password_input = soup.find("input", {"type": re.compile(r"^password$", re.IGNORECASE)})
    text = soup.get_text(" ", strip=True)
    return text, links, password_input is not None, comments


def parse_eml(path: str | Path) -> ParsedEmail:
    """Parse an .eml file into a structured, untrusted ParsedEmail.

    Attachments are never written to disk or executed; only size and SHA-256 are computed.
    """
    raw = Path(path).read_bytes()
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    text_parts: list[str] = []
    html_text_parts: list[str] = []
    links: list[Link] = []
    attachments: list[Attachment] = []
    html_comments: list[str] = []
    has_password_form = False
    attachment_index = 0

    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        content_type = part.get_content_type()
        if disposition == "attachment" or filename:
            attachment_index += 1
            data = _part_bytes(part)
            attachments.append(
                Attachment(
                    filename=_sanitize(filename or f"attachment-{attachment_index}"),
                    content_type=content_type,
                    size_bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                )
            )
            continue
        if content_type == "text/plain":
            text_parts.append(_part_text(part))
        elif content_type == "text/html":
            html = _part_text(part)
            extracted_text, html_links, password_form, comments = _extract_html(html)
            html_text_parts.append(extracted_text)
            links.extend(html_links)
            html_comments.extend(comments)
            has_password_form = has_password_form or password_form

    body_text = "\n".join(text_parts)[:MAX_BODY_STORE_CHARS]
    html_text = "\n".join(html_text_parts)[:MAX_BODY_STORE_CHARS]

    from_name, from_address = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    to_addresses = [
        addr for _, addr in getaddresses([str(v) for v in (msg.get_all("To") or [])]) if addr
    ]
    auth_headers = [
        _sanitize(str(h))
        for h in (msg.get_all("Authentication-Results") or []) + (msg.get_all("Received-SPF") or [])
    ]
    received_headers = [
        _sanitize(str(h)) for h in (msg.get_all("Received") or [])[:MAX_RECEIVED_HEADERS]
    ]

    return ParsedEmail(
        subject=_sanitize(str(msg.get("Subject", ""))),
        from_display=_sanitize(from_name),
        from_address=from_address.strip(),
        reply_to=reply_to.strip(),
        return_path=return_path.strip(),
        to=to_addresses,
        date=_sanitize(str(msg.get("Date", ""))),
        message_id=_sanitize(str(msg.get("Message-ID", ""))),
        auth_headers=auth_headers,
        received_headers=received_headers,
        body_text=body_text,
        body_html_text=html_text,
        links=links,
        has_password_form=has_password_form,
        attachments=attachments,
        html_comments=html_comments,
    )
