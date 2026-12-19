"""Shared HTTP request helper with retry, exponential backoff, and rate-limit handling."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import requests

MAX_RETRY_DELAY_SECONDS = 30.0


class EnrichmentError(Exception):
    """Raised when an external API call fails after retries."""


def request_with_retry(
    session: Any,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_retries: int = 3,
    backoff: float = 1.0,
    sleep: Callable[[float], None] = time.sleep,
) -> Any:
    """Perform an HTTP request, retrying on network errors, 429, and 5xx responses.

    Never includes headers in raised error messages so API keys cannot leak.
    """
    last_error = "request failed"
    for attempt in range(max_retries + 1):
        try:
            response = session.request(method, url, headers=headers, data=data, timeout=timeout)
        except requests.RequestException as exc:
            last_error = f"network error ({type(exc).__name__})"
            if attempt >= max_retries:
                break
            sleep(min(backoff * (2**attempt), MAX_RETRY_DELAY_SECONDS))
            continue

        status = response.status_code
        if status == 429:
            if attempt >= max_retries:
                raise EnrichmentError("rate limited (HTTP 429) after retries")
            retry_after = response.headers.get("Retry-After")
            try:
                delay = min(max(float(retry_after), 0.0), MAX_RETRY_DELAY_SECONDS)
            except (TypeError, ValueError):
                delay = min(backoff * (2**attempt), MAX_RETRY_DELAY_SECONDS)
            sleep(delay)
            continue
        if status >= 500:
            last_error = f"server error (HTTP {status})"
            if attempt >= max_retries:
                break
            sleep(min(backoff * (2**attempt), MAX_RETRY_DELAY_SECONDS))
            continue
        return response

    raise EnrichmentError(f"{last_error} after {max_retries + 1} attempts")
