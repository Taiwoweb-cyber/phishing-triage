"""URLhaus API client (POST lookups for URLs, hosts, and payload hashes)."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import requests

from ..audit import AuditLogger
from ..models import EnrichmentResult
from .http import EnrichmentError, request_with_retry

URLHAUS_API_BASE = "https://urlhaus-api.abuse.ch/v1"


class UrlhausClient:
    """Thin URLhaus API client authenticated with the Auth-Key header."""

    provider = "urlhaus"

    def __init__(
        self,
        auth_key: str,
        *,
        audit: AuditLogger,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff: float = 1.0,
        session: Any = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._auth_key = auth_key
        self._audit = audit
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff = backoff
        self._session = session if session is not None else requests.Session()
        self._sleep = sleep

    def lookup_url(self, url: str) -> EnrichmentResult:
        """Query URLhaus for a specific URL."""
        return self._lookup("url", url, "/url/", {"url": url})

    def lookup_host(self, host: str) -> EnrichmentResult:
        """Query URLhaus for a host (domain or IPv4)."""
        return self._lookup("host", host, "/host/", {"host": host})

    def lookup_payload(self, sha256: str) -> EnrichmentResult:
        """Query URLhaus for a payload by SHA-256 hash."""
        return self._lookup("sha256", sha256, "/payload/", {"sha256_hash": sha256})

    def _result(
        self,
        indicator_type: str,
        indicator: str,
        status: str,
        summary: str,
        malicious: bool = False,
        details: dict[str, Any] | None = None,
    ) -> EnrichmentResult:
        self._audit.log(f"urlhaus.{indicator_type}", indicator, f"{status}: {summary}")
        return EnrichmentResult(
            provider=self.provider,
            indicator_type=indicator_type,
            indicator=indicator,
            status=status,
            malicious=malicious,
            summary=summary,
            details=details or {},
        )

    def _lookup(
        self, indicator_type: str, indicator: str, path: str, form: dict[str, str]
    ) -> EnrichmentResult:
        try:
            response = request_with_retry(
                self._session,
                "POST",
                f"{URLHAUS_API_BASE}{path}",
                headers={"Auth-Key": self._auth_key, "Accept": "application/json"},
                data=form,
                timeout=self._timeout,
                max_retries=self._max_retries,
                backoff=self._backoff,
                sleep=self._sleep,
            )
        except EnrichmentError as exc:
            return self._result(indicator_type, indicator, "error", str(exc))

        if response.status_code in (401, 403):
            return self._result(
                indicator_type, indicator, "error",
                f"authentication failed (check URLHAUS_AUTH_KEY), HTTP {response.status_code}",
                details={"http_status": response.status_code},
            )
        if response.status_code != 200:
            return self._result(
                indicator_type, indicator, "error", f"HTTP {response.status_code}",
                details={"http_status": response.status_code},
            )

        try:
            payload = response.json()
        except ValueError:
            return self._result(indicator_type, indicator, "error", "Invalid JSON response")
        if not isinstance(payload, dict):
            return self._result(indicator_type, indicator, "error", "Unexpected response format")

        query_status = str(payload.get("query_status") or payload.get("query_staus") or "").lower()
        if query_status == "no_results":
            return self._result(indicator_type, indicator, "not_found", "Not listed on URLhaus")
        if query_status != "ok":
            return self._result(
                indicator_type, indicator, "error",
                f"unexpected query_status: {query_status or 'missing'}",
            )

        if indicator_type == "url":
            tags = payload.get("tags") or []
            threat = payload.get("threat")
            url_status = payload.get("url_status")
            summary = (
                f"Listed on URLhaus (status={url_status}, threat={threat}, tags={tags})"
            )
            details = {
                "url_status": url_status,
                "threat": threat,
                "tags": tags,
                "date_added": payload.get("date_added"),
                "blacklists": payload.get("blacklists") or {},
                "payload_count": len(payload.get("payloads") or []),
                "reference": payload.get("urlhaus_reference"),
            }
        elif indicator_type == "host":
            url_count = payload.get("url_count")
            summary = f"Host listed on URLhaus with {url_count} associated malicious URLs"
            details = {
                "url_count": url_count,
                "firstseen": payload.get("firstseen"),
                "blacklists": payload.get("blacklists") or {},
                "reference": payload.get("urlhaus_reference"),
            }
        else:
            signature = payload.get("signature")
            file_type = payload.get("file_type")
            url_count = payload.get("url_count")
            summary = (
                f"Payload listed on URLhaus (signature={signature}, file_type={file_type}, "
                f"urls={url_count})"
            )
            details = {
                "signature": signature,
                "file_type": file_type,
                "file_size": payload.get("file_size"),
                "url_count": url_count,
                "firstseen": payload.get("firstseen"),
                "reference": payload.get("urlhaus_reference"),
            }
        return self._result(indicator_type, indicator, "ok", summary, malicious=True, details=details)
