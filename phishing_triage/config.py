"""Configuration loaded from environment variables only (never hardcoded)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


@dataclass(frozen=True)
class Settings:
    """Runtime settings. API keys are optional; features degrade gracefully without them."""

    vt_api_key: str | None = None
    urlhaus_auth_key: str | None = None
    gemini_api_key: str | None = None
    gemini_model: str = DEFAULT_GEMINI_MODEL
    request_timeout: float = 10.0
    max_retries: int = 3
    backoff_seconds: float = 1.0
    cache_ttl_seconds: int = 86400
    db_path: Path = Path("phishing_triage.sqlite")
    audit_log_path: Path = Path("reports/audit.jsonl")
    reports_dir: Path = Path("reports")
    max_indicators_per_type: int = 15

    def secrets(self) -> list[str]:
        """Return configured secret values for redaction in logs and output."""
        return [k for k in (self.vt_api_key, self.urlhaus_auth_key, self.gemini_api_key) if k]


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def load_settings(env_file: str | Path | None = None) -> Settings:
    """Load settings from the environment, optionally seeding from a .env file."""
    if env_file is not None:
        load_dotenv(env_file, override=False)
    else:
        load_dotenv(override=False)
    model = _clean(os.getenv("GEMINI_MODEL")) or DEFAULT_GEMINI_MODEL
    return Settings(
        vt_api_key=_clean(os.getenv("VT_API_KEY")),
        urlhaus_auth_key=_clean(os.getenv("URLHAUS_AUTH_KEY")),
        gemini_api_key=_clean(os.getenv("GEMINI_API_KEY")),
        gemini_model=model,
    )
