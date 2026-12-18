from pathlib import Path

from phishing_triage.config import Settings, load_settings


def test_load_settings_from_env(monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "vt-secret")
    monkeypatch.setenv("URLHAUS_AUTH_KEY", "uh-secret")
    monkeypatch.setenv("GEMINI_API_KEY", "gm-secret")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test-model")
    settings = load_settings()
    assert settings.vt_api_key == "vt-secret"
    assert settings.urlhaus_auth_key == "uh-secret"
    assert settings.gemini_api_key == "gm-secret"
    assert settings.gemini_model == "gemini-test-model"
    assert set(settings.secrets()) == {"vt-secret", "uh-secret", "gm-secret"}


def test_load_settings_blank_keys_become_none(monkeypatch):
    for name in ("VT_API_KEY", "URLHAUS_AUTH_KEY", "GEMINI_API_KEY", "GEMINI_MODEL"):
        monkeypatch.setenv(name, "   ")
    settings = load_settings()
    assert settings.vt_api_key is None
    assert settings.urlhaus_auth_key is None
    assert settings.gemini_api_key is None
    assert settings.gemini_model == "gemini-3.5-flash-lite"
    assert settings.secrets() == []


def test_load_settings_from_env_file(tmp_path: Path, monkeypatch):
    for name in ("VT_API_KEY", "URLHAUS_AUTH_KEY", "GEMINI_API_KEY", "GEMINI_MODEL"):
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
