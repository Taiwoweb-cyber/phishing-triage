from pathlib import Path

import pytest

from phishing_triage.config import (
    DEFAULT_LLM_PROVIDER,
    DEFAULT_OLLAMA_MODEL,
    Settings,
    load_settings,
)


@pytest.fixture(autouse=True)
def _clear_llm_env(monkeypatch):
    for name in ("LLM_PROVIDER", "OLLAMA_MODEL", "OLLAMA_BASE_URL"):
        monkeypatch.delenv(name, raising=False)


def test_load_settings_from_env(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "vt-secret")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "uh-secret")
    monkeypatch.setenv("GEMINI_API_KEY", "gm-secret")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test-model")
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_MODEL", "llama-test-model")
    settings = load_settings()
    assert settings.vt_api_key == "vt-secret"
    assert settings.urlhaus_auth_key == "uh-secret"
    assert settings.gemini_api_key == "gm-secret"
    assert settings.gemini_model == "gemini-test-model"
    assert settings.llm_provider == "ollama"
    assert settings.ollama_model == "llama-test-model"
    assert set(settings.secrets()) == {"vt-secret", "uh-secret", "gm-secret"}


def test_load_settings_llm_provider_normalizes_and_fails_closed(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", " None ")
    settings = load_settings()
    assert settings.llm_provider == "none"
    monkeypatch.setenv("LLM_PROVIDER", "unexpected-provider")
    settings = load_settings()
    assert settings.llm_provider == "none"


def test_load_settings_blank_keys_become_none(monkeypatch):
    for name in ("VT_API_KEY", "URLHAUS_AUTH_KEY", "GEMINI_API_KEY", "GEMINI_MODEL"):
        monkeypatch.setenv(name, "   ")
    settings = load_settings()
    assert settings.vt_api_key is None
    assert settings.urlhaus_auth_key is None
    assert settings.gemini_api_key is None
    assert settings.gemini_model == "gemini-3.5-flash-lite"
    assert settings.llm_provider == DEFAULT_LLM_PROVIDER
    assert settings.ollama_model == DEFAULT_OLLAMA_MODEL
    assert settings.redact_body is False
    assert settings.secrets() == []


def test_load_settings_from_env_file(tmp_path: Path, monkeypatch):
    for name in (
        "VT_API_KEY",
        "URLHAUS_AUTH_KEY",
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "LLM_PROVIDER",
        "OLLAMA_MODEL",
    ):
        monkeypatch.delenv(name, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("VT_API_KEY=file-vt\nURLHAUS_AUTH_KEY=file-uh\n", encoding="utf-8")
    settings = load_settings(env_file)
    assert settings.vt_api_key == "file-vt"
    assert settings.urlhaus_auth_key == "file-uh"
    assert settings.gemini_api_key is None


def test_settings_defaults(tmp_path: Path):
    settings = Settings()
    assert settings.request_timeout > 0
    assert settings.max_retries >= 0
    assert settings.cache_ttl_seconds > 0
    assert settings.max_indicators_per_type > 0
    assert settings.secrets() == []
    assert settings.data_dir == Path("phishing-triage-data")
    assert settings.db_path == Path("phishing-triage-data/phishing_triage.sqlite")
    assert settings.audit_log_path == Path("phishing-triage-data/audit.jsonl")
    assert settings.reports_dir == Path("phishing-triage-data")

    custom = Settings(data_dir=tmp_path / "custom")
    assert custom.db_path == tmp_path / "custom" / "phishing_triage.sqlite"
    assert custom.audit_log_path == tmp_path / "custom" / "audit.jsonl"
    assert custom.reports_dir == tmp_path / "custom"


def test_load_settings_default_data_dir(tmp_path: Path, monkeypatch):
    for name in (
        "VT_API_KEY",
        "URLHAUS_AUTH_KEY",
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "PHISHING_TRIAGE_DATA_DIR",
        "PHISHING_TRIAGE_OUTPUT_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    settings = load_settings()
    assert settings.data_dir == Path("phishing-triage-data")
    assert settings.db_path == Path("phishing-triage-data/phishing_triage.sqlite")
    assert settings.audit_log_path == Path("phishing-triage-data/audit.jsonl")
    assert settings.reports_dir == Path("phishing-triage-data")


def test_load_settings_reads_dotenv_in_cwd_and_data_dir(tmp_path: Path, monkeypatch):
    for name in (
        "VT_API_KEY",
        "URLHAUS_AUTH_KEY",
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "PHISHING_TRIAGE_DATA_DIR",
        "PHISHING_TRIAGE_OUTPUT_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".env").write_text(
        "GEMINI_MODEL=model-from-cwd\nPHISHING_TRIAGE_DATA_DIR=./chosen-data\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    settings = load_settings()
    assert settings.gemini_model == "model-from-cwd"
    assert settings.data_dir == Path("chosen-data")
    assert settings.db_path == Path("chosen-data/phishing_triage.sqlite")
    assert settings.audit_log_path == Path("chosen-data/audit.jsonl")
    assert settings.reports_dir == Path("chosen-data")


def test_load_settings_data_dir_env_override(tmp_path: Path, monkeypatch):
    for name in ("PHISHING_TRIAGE_DATA_DIR", "PHISHING_TRIAGE_OUTPUT_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    data_dir = tmp_path / "env-data"
    monkeypatch.setenv("PHISHING_TRIAGE_DATA_DIR", str(data_dir))
    settings = load_settings()
    assert settings.data_dir == data_dir
    assert settings.db_path == data_dir / "phishing_triage.sqlite"
    assert settings.audit_log_path == data_dir / "audit.jsonl"
    assert settings.reports_dir == data_dir
