"""Enrichment orchestration with caching and graceful degradation."""

from __future__ import annotations

from collections.abc import Callable, Iterable

from ..audit import AuditLogger
from ..cache import Store
from ..config import Settings
from ..ioc import is_public_ip
from ..models import IOC, Attachment, EnrichmentResult, IOCType
from .urlhaus import UrlhausClient
from .virustotal import VirusTotalClient


def _cached_or_fetch(
    provider: str,
    indicator_type: str,
    indicator: str,
    fetch: Callable[[], EnrichmentResult] | None,
    *,
    store: Store | None,
    audit: AuditLogger,
    skip_reason: str | None = None,
) -> EnrichmentResult:
    if fetch is None:
        summary = skip_reason or "provider not configured"
        return EnrichmentResult(
            provider=provider,
            indicator_type=indicator_type,
            indicator=indicator,
            status="skipped",
            malicious=False,
            summary=summary,
        )
    if store is not None:
        cached = store.get_enrichment(provider, indicator_type, indicator)
        if cached is not None:
            audit.log("cache", f"{provider} {indicator_type} {indicator}", f"hit: {cached.get('summary', '')}")
            return EnrichmentResult(
                provider=provider,
                indicator_type=indicator_type,
                indicator=indicator,
                status=str(cached.get("status", "ok")),
                malicious=bool(cached.get("malicious", False)),
                summary=str(cached.get("summary", "")),
                details=dict(cached.get("details") or {}),
            )
    result = fetch()
    if store is not None and result.status in {"ok", "not_found"}:
        store.set_enrichment(
            provider,
            indicator_type,
            indicator,
            {
                "status": result.status,
                "malicious": result.malicious,
                "summary": result.summary,
                "details": result.details,
            },
        )
    return result


def enrich(
    iocs: Iterable[IOC],
    attachments: Iterable[Attachment],
    settings: Settings,
    audit: AuditLogger,
    *,
    store: Store | None = None,
    vt_client: VirusTotalClient | None = None,
    urlhaus_client: UrlhausClient | None = None,
) -> list[EnrichmentResult]:
    """Enrich extracted indicators via VirusTotal and URLhaus with caching.

    Missing API keys or client errors never raise; they yield skipped/error results.
    """
    if vt_client is None and settings.vt_api_key:
        vt_client = VirusTotalClient(
            settings.vt_api_key,
            audit=audit,
            timeout=settings.request_timeout,
            max_retries=settings.max_retries,
            backoff=settings.backoff_seconds,
        )
    if urlhaus_client is None and settings.urlhaus_auth_key:
        urlhaus_client = UrlhausClient(
            settings.urlhaus_auth_key,
            audit=audit,
            timeout=settings.request_timeout,
            max_retries=settings.max_retries,
            backoff=settings.backoff_seconds,
        )

    vt_skip = None if vt_client is not None else "VT_API_KEY not configured"
    uh_skip = None if urlhaus_client is not None else "URLHAUS_AUTH_KEY not configured"
    results: list[EnrichmentResult] = []
    counts: dict[IOCType, int] = {t: 0 for t in IOCType}

    for ioc in iocs:
        if counts[ioc.type] >= settings.max_indicators_per_type:
            continue
        counts[ioc.type] += 1
        if ioc.type is IOCType.URL:
            results.append(
                _cached_or_fetch(
                    "virustotal", "url", ioc.value,
                    (lambda u=ioc.value: vt_client.lookup_url(u)) if vt_client else None,
                    store=store, audit=audit, skip_reason=vt_skip,
                )
            )
            results.append(
                _cached_or_fetch(
                    "urlhaus", "url", ioc.value,
                    (lambda u=ioc.value: urlhaus_client.lookup_url(u)) if urlhaus_client else None,
                    store=store, audit=audit, skip_reason=uh_skip,
                )
            )
        elif ioc.type is IOCType.DOMAIN:
            results.append(
                _cached_or_fetch(
                    "virustotal", "domain", ioc.value,
                    (lambda d=ioc.value: vt_client.lookup_domain(d)) if vt_client else None,
                    store=store, audit=audit, skip_reason=vt_skip,
                )
            )
            results.append(
                _cached_or_fetch(
                    "urlhaus", "host", ioc.value,
                    (lambda h=ioc.value: urlhaus_client.lookup_host(h)) if urlhaus_client else None,
                    store=store, audit=audit, skip_reason=uh_skip,
                )
            )
        elif ioc.type is IOCType.IP:
            if not is_public_ip(ioc.value):
                results.append(
                    EnrichmentResult(
                        provider="virustotal", indicator_type="ip", indicator=ioc.value,
                        status="skipped", malicious=False,
                        summary="non-public IP address not queried",
                    )
                )
                continue
            results.append(
                _cached_or_fetch(
                    "virustotal", "ip", ioc.value,
                    (lambda ip=ioc.value: vt_client.lookup_ip(ip)) if vt_client else None,
                    store=store, audit=audit, skip_reason=vt_skip,
                )
            )
            results.append(
                _cached_or_fetch(
                    "urlhaus", "host", ioc.value,
                    (lambda h=ioc.value: urlhaus_client.lookup_host(h)) if urlhaus_client else None,
                    store=store, audit=audit, skip_reason=uh_skip,
                )
            )

    attachment_list = list(attachments)
    for attachment in attachment_list[: settings.max_indicators_per_type]:
        results.append(
            _cached_or_fetch(
                "virustotal", "sha256", attachment.sha256,
                (lambda h=attachment.sha256: vt_client.lookup_file_hash(h)) if vt_client else None,
                store=store, audit=audit, skip_reason=vt_skip,
            )
        )
        results.append(
            _cached_or_fetch(
                "urlhaus", "sha256", attachment.sha256,
                (lambda h=attachment.sha256: urlhaus_client.lookup_payload(h)) if urlhaus_client else None,
                store=store, audit=audit, skip_reason=uh_skip,
            )
        )

    return results
