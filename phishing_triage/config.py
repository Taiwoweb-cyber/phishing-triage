"""Configuration loaded from environment variables or a .env in the current directory."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

from .detection_config import CONFIG_ENV_VAR

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_LLM_PROVIDER = "gemini"
SUPPORTED_LLM_PROVIDERS = ("gemini", "ollama", "none")
DEFAULT_OLLAMA_MODEL = "llama3.2"
DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434"
DEFAULT_DATA_DIR = Path("phishing-triage-data")
DEFAULT_DB_FILENAME = "phishing_triage.sqlite"
DEFAULT_AUDIT_LOG_FILENAME = "audit.jsonl"
DATA_DIR_ENV_VAR = "PHISHING_TRIAGE_DATA_DIR"
CONFIG_DIR_ENV_VAR = CONFIG_ENV_VAR


def normalize_llm_provider(value: str | None) -> str:
    """Normalize an LLM provider name; unknown values fail closed to 'none'."""
    cleaned = (value or "").strip().lower()
    if not cleaned:
        return DEFAULT_LLM_PROVIDER
    return cleaned if cleaned in SUPPORTED_LLM_PROVIDERS else "none"


@dataclass(frozen=True)
class Settings:
    """Runtime settings. API keys are optional; features degrade gracefully without them."""

    vt_api_key: str | None = None
    urlhaus_auth_key: str | None = None
    gemini_api_key: str | None = None
    gemini_model: str = DEFAULT_GEMINI_MODEL
    llm_provider: str = DEFAULT_LLM_PROVIDER
    ollama_model: str = DEFAULT_OLLAMA_MODEL
    ollama_base_url: str = DEFAULT_OLLAMA_BASE_URL
    redact_body: bool = False
    request_timeout: float = 10.0
    max_retries: int = 3
    backoff_seconds: float = 1.0
    cache_ttl_seconds: int = 86400
    data_dir: Path = DEFAULT_DATA_DIR
    db_path: Path | None = None
    audit_log_path: Path | None = None
    reports_dir: Path | None = None
    config_dir: Path | None = None
    max_indicators_per_type: int = 15

    def __post_init__(self) -> None:
        object.__setattr__(self, "llm_provider", normalize_llm_provider(self.llm_provider))
        if not str(self.ollama_base_url).strip():
            object.__setattr__(self, "ollama_base_url", DEFAULT_OLLAMA_BASE_URL)
        if not str(self.ollama_model).strip():
            object.__setattr__(self, "ollama_model", DEFAULT_OLLAMA_MODEL)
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


def _resolve_config_dir() -> Path | None:
    raw = _clean(os.getenv(CONFIG_DIR_ENV_VAR))
    return Path(raw).expanduser() if raw else None


def load_settings(env_file: str | Path | None = None) -> Settings:
    """Load settings from the environment, seeding from .env in the current directory.

    When env_file is provided explicitly, only that file is loaded. Existing environment
    variables always take precedence over values from the .env file.
    """
    env_path = Path(env_file) if env_file is not None else Path.cwd() / ".env"
    load_dotenv(env_path, override=False)
    model = _clean(os.getenv("GEMINI_MODEL")) or DEFAULT_GEMINI_MODEL
    ollama_model = _clean(os.getenv("OLLAMA_MODEL")) or DEFAULT_OLLAMA_MODEL
    ollama_base_url = _clean(os.getenv("OLLAMA_BASE_URL")) or DEFAULT_OLLAMA_BASE_URL
    return Settings(
        vt_api_key=_clean(os.getenv("VT_API_KEY")),
        urlhaus_auth_key=_clean(os.getenv("URLHAUS_AUTH_KEY")),
        gemini_api_key=_clean(os.getenv("GEMINI_API_KEY")),
        gemini_model=model,
        llm_provider=normalize_llm_provider(_clean(os.getenv("LLM_PROVIDER"))),
        ollama_model=ollama_model,
        ollama_base_url=ollama_base_url,
        data_dir=_resolve_data_dir(),
        config_dir=_resolve_config_dir(),
    )
