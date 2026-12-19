import json
import sys
import tomllib
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import app
from phishing_triage.config import Settings


def _settings(tmp_path: Path, *, llm_provider: str = "none") -> Settings:
    data_dir = tmp_path / "ui-data"
    return Settings(
        data_dir=data_dir,
        db_path=data_dir / "cases.sqlite",
        audit_log_path=data_dir / "audit.jsonl",
        reports_dir=data_dir,
        vt_api_key=None,
        urlhaus_auth_key=None,
        gemini_api_key=None,
        llm_provider=llm_provider,
    )


def _raw_report() -> dict[str, Any]:
    return {
        "verdict": "MALICIOUS",
        "confidence": 0.91,
        "heuristic_score": 77,
        "heuristic_verdict": "MALICIOUS",
        "rationale": "Visit http://paypal-verify.tk/login or email alerts@paypal-verify.tk",
        "guardrail_override": False,
        "injection_detected": False,
        "heuristic_findings": [
            {
                "id": "H1",
                "name": "lookalike_domain",
                "severity": "high",
                "points": 35,
                "description": "http://paypal-verify.tk imitates paypal",
                "evidence": ["Link http://paypal-verify.tk/login"],
            }
        ],
        "iocs": [
            {
                "type": "url",
                "value": "http://paypal-verify.tk/login?token=secret",
                "sources": ["email"],
            },
            {
                "type": "ip",
                "value": "203.0.113.10",
                "sources": ["email"],
            },
        ],
        "enrichments": [
            {
                "id": "E1",
                "provider": "virustotal",
                "indicator_type": "url",
                "indicator": "http://paypal-verify.tk/login",
                "status": "ok",
                "malicious": True,
                "summary": "malicious http://paypal-verify.tk/login",
            }
        ],
        "attachments": [],
    }


class FakeConfig:
    def __init__(self, address: str = "127.0.0.1") -> None:
        self.address = address

    def get_option(self, key: str) -> Any:
        if key == "server.address":
            return self.address
        return None


class FakeUploadedFile:
    def __init__(self, data: bytes, name: str = "sample.eml") -> None:
        self._data = data
        self.name = name

    def getvalue(self) -> bytes:
        return self._data


class FakeStreamlit(ModuleType):
    """Minimal streamlit stub allowing run_app to be exercised without a server."""

    def __init__(self, uploaded: FakeUploadedFile | None = None) -> None:
        super().__init__("streamlit")
        self.calls: list[tuple[str, Any]] = []
        self.session_state: dict[str, Any] = {}
        self.uploaded = uploaded
        self.config = FakeConfig()

    def set_page_config(self, **kwargs: Any) -> None:
        self.calls.append(("set_page_config", kwargs))

    def title(self, text: str) -> None:
        self.calls.append(("title", text))

    def caption(self, text: str) -> None:
        self.calls.append(("caption", text))

    def error(self, text: str) -> None:
        self.calls.append(("error", text))

    def warning(self, text: str) -> None:
        self.calls.append(("warning", text))

    def success(self, text: str) -> None:
        self.calls.append(("success", text))

    def info(self, text: str) -> None:
        self.calls.append(("info", text))

    def markdown(self, text: str) -> None:
        self.calls.append(("markdown", text))

    def subheader(self, text: str) -> None:
        self.calls.append(("subheader", text))

    def dataframe(self, data: Any, **kwargs: Any) -> None:
        self.calls.append(("dataframe", data))

    def download_button(self, **kwargs: Any) -> None:
        self.calls.append(("download_button", kwargs))

    def file_uploader(self, label: str, **kwargs: Any) -> FakeUploadedFile | None:
        self.calls.append(("file_uploader", label))
        return self.uploaded

    @contextmanager
    def spinner(self, text: str):
        self.calls.append(("spinner", text))
        yield

    def stop(self) -> None:
        raise RuntimeError("streamlit stop called")


def test_defang_report_recursively_defangs_and_is_idempotent():
    report = _raw_report()
    sanitized = app.defang_report(report)
    serialized = json.dumps(sanitized)
    assert "http://paypal-verify.tk" not in serialized
    assert "203.0.113.10" not in serialized
    assert "alerts@paypal-verify.tk" not in serialized
    assert "hxxp://paypal-verify[.]tk/login" in serialized
    assert "203[.]0[.]113[.]10" in serialized
    assert "alerts[@]paypal-verify[.]tk" in serialized
    assert app.defang_report(sanitized) == sanitized


def test_report_json_bytes_is_valid_and_defanged():
    payload = app.report_json_bytes(_raw_report())
    text = payload.decode("utf-8")
    assert "http://paypal-verify.tk" not in text
    assert "203.0.113.10" not in text
    parsed = json.loads(text)
    assert parsed["verdict"] == "MALICIOUS"
    assert parsed["iocs"][0]["value"].startswith("hxxp://")


def test_llm_privacy_warning_only_when_provider_enabled(tmp_path: Path):
    assert app.llm_privacy_warning(_settings(tmp_path, llm_provider="none")) is None
    gemini = app.llm_privacy_warning(_settings(tmp_path, llm_provider="gemini"))
    assert gemini is not None
    assert "gemini" in gemini
    assert "sent to that provider" in gemini
    assert "LLM_PROVIDER=none" in gemini
    ollama = app.llm_privacy_warning(_settings(tmp_path, llm_provider="ollama"))
    assert ollama is not None
    assert "ollama" in ollama
    assert "sent to that provider" in ollama


def test_rows_are_defanged_evidence_iocs_and_threat_intel():
    report = _raw_report()
    rows = {
        "evidence": app.evidence_rows(report),
        "iocs": app.ioc_rows(report),
        "enrichments": app.enrichment_rows(report),
    }
    serialized = json.dumps(rows)
    assert "http://paypal-verify.tk" not in serialized
    assert "203.0.113.10" not in serialized
    assert "alerts@paypal-verify.tk" not in serialized
    assert rows["evidence"][0]["Points"] == 35
    assert rows["evidence"][0]["Finding"] == "lookalike_domain"
    assert rows["iocs"][0]["Type"] == "url"
    assert rows["iocs"][0]["Value"].startswith("hxxp://")
    assert rows["enrichments"][0]["Provider"] == "virustotal"
    assert rows["enrichments"][0]["Malicious"] == "yes"


def test_is_loopback_address():
    assert app.is_loopback_address(None) is True
    assert app.is_loopback_address("") is True
    assert app.is_loopback_address("127.0.0.1") is True
    assert app.is_loopback_address("localhost") is True
    assert app.is_loopback_address("::1") is True
    assert app.is_loopback_address("0.0.0.0") is False
    assert app.is_loopback_address("192.168.1.20") is False


def test_triage_email_bytes_offline_and_defanged(phishing_eml: Path, tmp_path: Path):
    report = app.triage_email_bytes(
        phishing_eml.read_bytes(),
        _settings(tmp_path),
        do_enrich=False,
        do_llm=False,
    )
    assert report["verdict"] == "MALICIOUS"
    assert report["input_file"] == "upload.eml"
    text = json.dumps(report)
    assert "http://paypal-verify.tk" not in text
    assert "hxxp://paypal-verify[.]tk/login" in text
    with pytest.raises(ValueError):
        app.triage_email_bytes(b"", _settings(tmp_path), do_enrich=False, do_llm=False)


def test_render_report_banner_tables_and_download():
    st = FakeStreamlit()
    app.render_report(st, _raw_report())
    calls = {name: [payload for kind, payload in st.calls if kind == name] for name, _ in st.calls}
    assert any("MALICIOUS" in message for message in calls["error"])
    assert calls["dataframe"]
    assert calls["download_button"][0]["label"] == "Download JSON report"
    assert calls["download_button"][0]["mime"] == "application/json"
    download_text = calls["download_button"][0]["data"].decode("utf-8")
    assert "http://paypal-verify.tk" not in download_text
    assert "hxxp://paypal-verify[.]tk/login" in download_text
    assert "http://paypal-verify.tk" not in repr(st.calls)


def test_render_report_verdict_banner_levels():
    for verdict, kind in (
        ("MALICIOUS", "error"),
        ("SUSPICIOUS", "warning"),
        ("LIKELY_SAFE", "success"),
    ):
        st = FakeStreamlit()
        report = _raw_report()
        report["verdict"] = verdict
        app.render_report(st, report)
        banner_calls = [payload for name, payload in st.calls if name == kind]
        assert any(verdict in message for message in banner_calls)


def test_run_app_warns_for_llm_provider_and_renders_upload(
    phishing_eml: Path, tmp_path: Path, monkeypatch
):
    fake_st = FakeStreamlit(FakeUploadedFile(phishing_eml.read_bytes()))
    monkeypatch.setitem(sys.modules, "streamlit", fake_st)
    monkeypatch.setattr(
        app,
        "load_settings",
        lambda: _settings(tmp_path, llm_provider="gemini"),
    )
    app.run_app()

    warnings = [payload for name, payload in fake_st.calls if name == "warning"]
    assert any("gemini" in warning and "sent to that provider" in warning for warning in warnings)
    errors = [payload for name, payload in fake_st.calls if name == "error"]
    assert any("MALICIOUS" in message for message in errors)
    downloads = [payload for name, payload in fake_st.calls if name == "download_button"]
    assert downloads and downloads[0]["label"] == "Download JSON report"
    assert "http://paypal-verify.tk" not in repr(fake_st.calls)


def test_run_app_rejects_non_loopback_bind(tmp_path: Path, monkeypatch):
    fake_st = FakeStreamlit()
    fake_st.config = FakeConfig("0.0.0.0")
    monkeypatch.setitem(sys.modules, "streamlit", fake_st)
    monkeypatch.setattr(app, "load_settings", lambda: _settings(tmp_path))
    with pytest.raises(RuntimeError, match="stop"):
        app.run_app()
    errors = [payload for name, payload in fake_st.calls if name == "error"]
    assert any("localhost" in message for message in errors)


def test_ui_extra_and_localhost_config_exist():
    root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    ui_deps = pyproject["project"]["optional-dependencies"]["ui"]
    assert any(dep.startswith("streamlit") for dep in ui_deps)
    config = tomllib.loads((root / ".streamlit/config.toml").read_text(encoding="utf-8"))
    assert config["server"]["address"] == "127.0.0.1"
