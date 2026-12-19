"""Configuration loaded from environment variables or a .env in the current directory."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_DATA_DIR = Path("phishing-triage-data")
DEFAULT_DB_FILENAME = "phishing_triage.sqlite"
DEFAULT_AUDIT_LOG_FILENAME = "audit.jsonl"
DATA_DIR_ENV_VAR = "PHISHING_TRIAGE_DATA_DIR"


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
    data_dir: Path = DEFAULT_DATA_DIR
    db_path: Path | None = None
    audit_log_path: Path | None = None
    reports_dir: Path | None = None
    max_indicators_per_type: int = 15

    def __post_init__(self) -> None:
        if self.db_path is None:
            object.__setattr__(self, "db_path", self.data_dir / DEFAULT_DB_FILENAME)
        if self.audit_log_path is None:
            object.__setattr__(self, "audit_log_path", self.data_dir / DEFAULT_AUDIT_LOG_FILENAME)
        if self.reports_dir is None:
            object.__setattr__(self, "reports_dir", self.data_dir)

    def secrets(self) -> list[str]:
        """Return configured secret values for redaction in logs and output."""
        return [k for k in (self.vt_api_key, self.urlhaus_auth_key, self.gemini_api_key) if k]


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    value = value.strip()
    return value or None


def _resolve_data_dir() -> Path:
    raw = _clean(os.getenv(DATA_DIR_ENV_VAR)) or _clean(os.getenv("PHISHING_TRIAGE_OUTPUT_DIR"))
    return Path(raw).expanduser() if raw else DEFAULT_DATA_DIR


def load_settings(env_file: str | Path | None = None) -> Settings:
    """Load settings from the environment, seeding from .env in the current directory.

    When env_file is provided explicitly, only that file is loaded. Existing environment
    variables always take precedence over values from the .env file.
    """
    env_path = Path(env_file) if env_file is not None else Path.cwd() / ".env"
    load_dotenv(env_path, override=False)
    model = _clean(os.getenv("GEMINI_MODEL")) or DEFAULT_GEMINI_MODEL
    return Settings(
        vt_api_key=_clean(os.getenv("VT_API_KEY")),
        urlhaus_auth_key=_clean(os.getenv("URLHAUS_AUTH_KEY")),
        gemini_api_key=_clean(os.getenv("GEMINI_API_KEY")),
        gemini_model=model,
        data_dir=_resolve_data_dir(),
    )
