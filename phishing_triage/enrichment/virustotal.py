"""VirusTotal API v3 client (GET-only lookups; never submits or visits URLs)."""

from __future__ import annotations

import base64
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import requests

from ..audit import AuditLogger
from ..models import EnrichmentResult
from .http import EnrichmentError, request_with_retry

VT_API_BASE = "https://www.virustotal.com/api/v3"


def url_id(url: str) -> str:
    """Compute VirusTotal's URL identifier: URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


class VirusTotalClient:
    """Thin VirusTotal v3 lookup client for URLs, domains, IPs, and file hashes."""

    provider = "virustotal"

    def __init__(
        self,
        api_key: str,
        *,
        audit: AuditLogger,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff: float = 1.0,
        session: Any = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._api_key = api_key
        self._audit = audit
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff = backoff
        self._session = session if session is not None else requests.Session()
        self._sleep = sleep

    def lookup_url(self, url: str) -> EnrichmentResult:
        """Look up an existing VirusTotal URL report."""
        return self._lookup("url", url, f"/urls/{url_id(url)}")

    def lookup_domain(self, domain: str) -> EnrichmentResult:
        """Look up a domain report."""
        return self._lookup("domain", domain, f"/domains/{quote(domain, safe='')}")

    def lookup_ip(self, ip: str) -> EnrichmentResult:
        """Look up an IP address report."""
        return self._lookup("ip", ip, f"/ip_addresses/{quote(ip, safe='')}")

    def lookup_file_hash(self, sha256: str) -> EnrichmentResult:
        """Look up a file report by SHA-256 hash."""
        return self._lookup("sha256", sha256, f"/files/{quote(sha256, safe='')}")

    def _result(
        self,
        indicator_type: str,
        indicator: str,
        status: str,
        summary: str,
        malicious: bool = False,
        details: dict[str, Any] | None = None,
    ) -> EnrichmentResult:
        self._audit.log(f"virustotal.{indicator_type}", indicator, f"{status}: {summary}")
        return EnrichmentResult(
            provider=self.provider,
            indicator_type=indicator_type,
            indicator=indicator,
            status=status,
            malicious=malicious,
            summary=summary,
            details=details or {},
        )

    def _lookup(self, indicator_type: str, indicator: str, path: str) -> EnrichmentResult:
        try:
            response = request_with_retry(
                self._session,
                "GET",
                f"{VT_API_BASE}{path}",
                headers={"x-apikey": self._api_key, "Accept": "application/json"},
                timeout=self._timeout,
                max_retries=self._max_retries,
                backoff=self._backoff,
                sleep=self._sleep,
            )
        except EnrichmentError as exc:
            return self._result(indicator_type, indicator, "error", str(exc))

        if response.status_code == 404:
            return self._result(
                indicator_type, indicator, "not_found", "No VirusTotal report found",
                details={"http_status": 404},
            )
        if response.status_code != 200:
            hint = " (authentication failed; check VT_API_KEY)" if response.status_code in (401, 403) else ""
            return self._result(
                indicator_type, indicator, "error", f"HTTP {response.status_code}{hint}",
                details={"http_status": response.status_code},
            )

        try:
            payload = response.json()
        except ValueError:
            return self._result(indicator_type, indicator, "error", "Invalid JSON response")

        attributes = ((payload.get("data") or {}).get("attributes") or {}) if isinstance(payload, dict) else {}
        stats = attributes.get("last_analysis_stats") or {}
        if not isinstance(stats, dict):
            stats = {}
        malicious_count = int(stats.get("malicious") or 0)
        suspicious_count = int(stats.get("suspicious") or 0)
        harmless_count = int(stats.get("harmless") or 0)
        undetected_count = int(stats.get("undetected") or 0)
        timeout_count = int(stats.get("timeout") or 0)
        total = malicious_count + suspicious_count + harmless_count + undetected_count + timeout_count
        details = {
            "malicious": malicious_count,
            "suspicious": suspicious_count,
            "harmless": harmless_count,
            "undetected": undetected_count,
            "timeout": timeout_count,
            "total_engines": total,
            "reputation": attributes.get("reputation"),
        }
        if total:
            summary = (
                f"{malicious_count} malicious, {suspicious_count} suspicious detections "
                f"across {total} engines"
            )
        else:
            summary = "Report found but no analysis stats available"
        return self._result(
            indicator_type, indicator, "ok", summary, malicious=malicious_count > 0, details=details
        )
