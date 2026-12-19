import base64
import hmac
import json
import time
from pathlib import Path

import pytest

from phishing_triage.cli import main
from phishing_triage.config import Settings
from phishing_triage.models import Verdict, VerdictResult
from phishing_triage.service import (
    DEFAULT_SERVICE_HOST,
    DEFAULT_SERVICE_MAX_UPLOAD_BYTES,
    DEFAULT_SERVICE_PORT,
    DEFAULT_SERVICE_REQUEST_TIMEOUT,
    ServiceConfig,
    ServiceConfigError,
    ServiceResponse,
    TriageRequestHandler,
    TriageService,
    create_server,
    dispatch_request,
    is_authorized,
    load_service_token,
    resolve_service_host,
    resolve_service_max_upload_bytes,
    resolve_service_port,
    resolve_service_request_timeout,
)


@pytest.fixture(autouse=True)
def _blank_environment(monkeypatch):
    for name in (
        "VT_API_KEY",
        "URLHAUS_AUTH_KEY",
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "LLM_PROVIDER",
        "OLLAMA_MODEL",
        "OLLAMA_BASE_URL",
        "PHISHING_TRIAGE_DATA_DIR",
        "PHISHING_TRIAGE_OUTPUT_DIR",
        "PHISHING_TRIAGE_CONFIG",
        "SERVICE_TOKEN",
        "SERVICE_HOST",
        "SERVICE_PORT",
        "SERVICE_MAX_UPLOAD_BYTES",
        "SERVICE_REQUEST_TIMEOUT",
    ):
        monkeypatch.setenv(name, "")


class TestResponse:
    """Response wrapper returned by the in-process test client."""

    __test__ = False

    def __init__(self, response: ServiceResponse) -> None:
        self.status_code = response.status
        self.headers = response.headers
        self.body = response.body_bytes()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8")

    def json(self):
        return json.loads(self.text)


class TestClient:
    """In-process test client: exercises auth, decoding, timeout, and pipeline wiring."""

    __test__ = False

    def __init__(self, service: TriageService) -> None:
        self.service = service

    def request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes = b"",
    ) -> TestResponse:
        response = dispatch_request(
            self.service, method, path, headers or {}, content
        )
        return TestResponse(response)

    def post(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes = b"",
    ) -> TestResponse:
        return self.request("POST", path, headers=headers, content=content)


def _settings(tmp_path: Path) -> Settings:
    data_dir = tmp_path / "service-data"
    return Settings(
        data_dir=data_dir,
        db_path=data_dir / "cases.sqlite",
        audit_log_path=data_dir / "audit.jsonl",
        reports_dir=data_dir,
        vt_api_key=None,
        urlhaus_auth_key=None,
        gemini_api_key=None,
        llm_provider="none",
    )


def _config(
    tmp_path: Path,
    *,
    token: str = "test-service-token",
    max_upload_bytes: int = DEFAULT_SERVICE_MAX_UPLOAD_BYTES,
    request_timeout: float = DEFAULT_SERVICE_REQUEST_TIMEOUT,
    do_llm: bool = False,
) -> ServiceConfig:
    return ServiceConfig(
        settings=_settings(tmp_path),
        token=token,
        max_upload_bytes=max_upload_bytes,
        request_timeout=request_timeout,
        do_enrich=False,
        do_llm=do_llm,
    )


def _multipart(
    raw: bytes,
    *,
    field: str = "file",
    filename: str = "message.eml",
    boundary: str = "----phishing-triage-test-boundary",
) -> tuple[str, bytes]:
    content_type = f"multipart/form-data; boundary={boundary}"
    body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: message/rfc822\r\n\r\n"
    ).encode() + raw + f"\r\n--{boundary}--\r\n".encode()
    return content_type, body


def _auth(token: str = "test-service-token") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_service_defaults_use_loopback():
    assert DEFAULT_SERVICE_HOST == "127.0.0.1"
    assert DEFAULT_SERVICE_PORT == 8000
    assert DEFAULT_SERVICE_MAX_UPLOAD_BYTES == 5 * 1024 * 1024
    assert DEFAULT_SERVICE_REQUEST_TIMEOUT == 30.0
    assert resolve_service_host() == "127.0.0.1"
    assert resolve_service_port() == 8000
    assert resolve_service_max_upload_bytes() == DEFAULT_SERVICE_MAX_UPLOAD_BYTES
    assert resolve_service_request_timeout() == DEFAULT_SERVICE_REQUEST_TIMEOUT


def test_service_environment_overrides(monkeypatch):
    monkeypatch.setenv("SERVICE_PORT", "9123")
    monkeypatch.setenv("SERVICE_MAX_UPLOAD_BYTES", "2048")
    monkeypatch.setenv("SERVICE_REQUEST_TIMEOUT", "4.5")
    assert resolve_service_host() == DEFAULT_SERVICE_HOST
    assert resolve_service_port() == 9123
    assert resolve_service_max_upload_bytes() == 2048
    assert resolve_service_request_timeout() == 4.5
    assert resolve_service_port(9999) == 9999
    assert resolve_service_host("127.0.0.2") == "127.0.0.2"


def test_service_host_requires_explicit_flag_to_leave_loopback(monkeypatch):
    monkeypatch.setenv("SERVICE_HOST", "0.0.0.0")
    assert resolve_service_host() == DEFAULT_SERVICE_HOST
    assert resolve_service_host("") == DEFAULT_SERVICE_HOST
    assert resolve_service_host("   ") == DEFAULT_SERVICE_HOST
    assert resolve_service_host(" 0.0.0.0 ") == "0.0.0.0"


def test_service_rejects_invalid_environment_values(monkeypatch):
    monkeypatch.setenv("SERVICE_PORT", "not-a-port")
    with pytest.raises(ServiceConfigError):
        resolve_service_port()
    monkeypatch.setenv("SERVICE_MAX_UPLOAD_BYTES", "0")
    with pytest.raises(ServiceConfigError):
        resolve_service_max_upload_bytes()
    monkeypatch.setenv("SERVICE_REQUEST_TIMEOUT", "-1")
    with pytest.raises(ServiceConfigError):
        resolve_service_request_timeout()


def test_serve_refuses_to_start_without_service_token(tmp_path: Path, capsys):
    with pytest.raises(ServiceConfigError, match="SERVICE_TOKEN"):
        load_service_token()
    config = _config(tmp_path, token="")
    with pytest.raises(ServiceConfigError, match="SERVICE_TOKEN"):
        config.validate()
    with pytest.raises(ServiceConfigError, match="SERVICE_TOKEN"):
        create_server(config)

    code = main(["serve", "--output-dir", str(tmp_path / "data")])
    captured = capsys.readouterr()
    assert code == 1
    assert "SERVICE_TOKEN" in captured.err
    assert "listening on" not in captured.out


def test_serve_cli_rejects_whitespace_token(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setenv("SERVICE_TOKEN", "   ")
    code = main(["serve", "--output-dir", str(tmp_path / "data")])
    captured = capsys.readouterr()
    assert code == 1
    assert "SERVICE_TOKEN" in captured.err


def test_serve_cli_wires_configuration_without_binding(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("SERVICE_TOKEN", "cli-secret-token")
    captured_config: dict[str, ServiceConfig] = {}

    class FakeServer:
        server_address = ("127.0.0.1", 8123)
        closed = False

        def serve_forever(self) -> None:
            return None

        def server_close(self) -> None:
            self.closed = True

    fake_server = FakeServer()

    def fake_create_server(config: ServiceConfig) -> FakeServer:
        config.validate()
        captured_config["config"] = config
        return fake_server

    monkeypatch.setattr("phishing_triage.cli.create_server", fake_create_server)
    code = main(
        [
            "serve",
            "--no-enrich",
            "--no-llm",
            "--output-dir",
            str(tmp_path / "data"),
            "--max-upload-bytes",
            "4096",
            "--request-timeout",
            "2.5",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert fake_server.closed is True
    config = captured_config["config"]
    assert config.host == "127.0.0.1"
    assert config.port == 8000
    assert config.max_upload_bytes == 4096
    assert config.request_timeout == 2.5
    assert config.do_enrich is False
    assert config.do_llm is False
    assert config.token == "cli-secret-token"
    assert "http://127.0.0.1:8123" in captured.out
    assert "Warning" not in captured.err
    assert "cli-secret-token" not in captured.out
    assert "cli-secret-token" not in captured.err


def test_serve_cli_ignores_service_host_env_without_explicit_flag(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("SERVICE_TOKEN", "cli-secret-token")
    monkeypatch.setenv("SERVICE_HOST", "0.0.0.0")
    captured_config: dict[str, ServiceConfig] = {}

    class FakeServer:
        server_address = ("127.0.0.1", 8123)

        def serve_forever(self) -> None:
            return None

        def server_close(self) -> None:
            return None

    def fake_create_server(config: ServiceConfig) -> FakeServer:
        config.validate()
        captured_config["config"] = config
        return FakeServer()

    monkeypatch.setattr("phishing_triage.cli.create_server", fake_create_server)
    code = main(
        [
            "serve",
            "--no-enrich",
            "--no-llm",
            "--output-dir",
            str(tmp_path / "data"),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured_config["config"].host == DEFAULT_SERVICE_HOST
    assert "Warning" not in captured.err
    assert "Warning" not in captured.out


def test_serve_cli_warns_for_explicit_non_loopback_host(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("SERVICE_TOKEN", "cli-secret-token")
    captured_config: dict[str, ServiceConfig] = {}

    class FakeServer:
        server_address = ("0.0.0.0", 8123)

        def serve_forever(self) -> None:
            return None

        def server_close(self) -> None:
            return None

    def fake_create_server(config: ServiceConfig) -> FakeServer:
        config.validate()
        captured_config["config"] = config
        return FakeServer()

    monkeypatch.setattr("phishing_triage.cli.create_server", fake_create_server)
    code = main(
        [
            "serve",
            "--no-enrich",
            "--no-llm",
            "--host",
            "0.0.0.0",
            "--output-dir",
            str(tmp_path / "data"),
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured_config["config"].host == "0.0.0.0"
    assert "Warning" in captured.err
    assert "0.0.0.0" in captured.err
    assert "TLS-terminating reverse proxy" in captured.err
    assert "cli-secret-token" not in captured.out
    assert "cli-secret-token" not in captured.err


def test_is_authorized_uses_constant_time_comparison():
    calls: list[tuple[bytes, bytes]] = []
    real_compare = hmac.compare_digest

    def spy(left: bytes, right: bytes) -> bool:
        calls.append((left, right))
        return real_compare(left, right)

    import phishing_triage.service as service_module

    service_module.hmac.compare_digest = spy
    try:
        assert is_authorized(_auth("test-service-token"), "test-service-token") is True
        assert is_authorized(_auth("wrong-token"), "test-service-token") is False
        assert is_authorized({}, "test-service-token") is False
    finally:
        service_module.hmac.compare_digest = real_compare
    assert len(calls) == 2


def test_request_handler_suppresses_access_logs(capsys):
    handler = object.__new__(TriageRequestHandler)
    handler.log_message(
        "POST /triage %s", "UNIQUE_BODY_MARKER_98765 super-secret-service-token-98765"
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_serve_cli_rejects_invalid_service_environment(
    tmp_path: Path, monkeypatch, capsys
):
    monkeypatch.setenv("SERVICE_TOKEN", "secret")
    monkeypatch.setenv("SERVICE_PORT", "not-a-port")
    code = main(["serve", "--output-dir", str(tmp_path / "data")])
    captured = capsys.readouterr()
    assert code == 1
    assert "SERVICE_PORT" in captured.err
    assert "secret" not in captured.err


@pytest.mark.parametrize("field", ["file", "email", "eml"])
def test_multipart_upload_returns_defanged_json_report(
    phishing_eml: Path, tmp_path: Path, field: str
):
    raw = phishing_eml.read_bytes()
    content_type, body = _multipart(raw, field=field)
    client = TestClient(TriageService(_config(tmp_path)))
    response = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": content_type},
        content=body,
    )
    assert response.status_code == 200
    report = response.json()
    assert report["verdict"] == "MALICIOUS"
    assert report["input_file"] == "upload.eml"
    assert report["llm_provider"] == "none"
    assert report["guardrail_override"] is False
    assert "hxxp://paypal-verify[.]tk/login" in response.text
    assert "http://paypal-verify.tk" not in response.text


def test_base64_json_upload_returns_json_report(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    payload = json.dumps({"email_base64": base64.b64encode(raw).decode("ascii")})
    client = TestClient(TriageService(_config(tmp_path)))
    response = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": "application/json"},
        content=payload.encode("utf-8"),
    )
    assert response.status_code == 200
    report = response.json()
    assert report["verdict"] == "MALICIOUS"
    assert report["llm_provider"] == "none"


def test_raw_rfc822_upload_returns_json_report(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    client = TestClient(TriageService(_config(tmp_path)))
    response = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": "message/rfc822"},
        content=raw,
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "MALICIOUS"


def test_triage_requires_valid_authorization_header(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    content_type, body = _multipart(raw)
    client = TestClient(TriageService(_config(tmp_path)))

    missing = client.post("/triage", headers={"Content-Type": content_type}, content=body)
    assert missing.status_code == 401
    assert missing.json() == {"error": "unauthorized"}
    assert missing.headers["WWW-Authenticate"] == "Bearer"

    wrong = client.post(
        "/triage",
        headers={**_auth("wrong-token"), "Content-Type": content_type},
        content=body,
    )
    assert wrong.status_code == 401
    assert "test-service-token" not in wrong.text

    raw_token = client.post(
        "/triage",
        headers={
            "Authorization": "test-service-token",
            "Content-Type": content_type,
        },
        content=body,
    )
    assert raw_token.status_code == 200


def test_multipart_extraction_preserves_exact_eml_bytes(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    content_type, body = _multipart(raw)
    service = TriageService(_config(tmp_path))
    captured: dict[str, bytes] = {}

    def fake_triage_bytes(data: bytes) -> dict[str, object]:
        captured["data"] = data
        return {"verdict": "LIKELY_SAFE"}

    service.triage_bytes = fake_triage_bytes  # type: ignore[method-assign]
    response = dispatch_request(
        service,
        "POST",
        "/triage",
        {**_auth(), "Content-Type": content_type},
        body,
    )
    assert response.status == 200
    assert captured["data"] == raw


def test_upload_size_limit_for_multipart_json_and_raw(
    phishing_eml: Path, tmp_path: Path
):
    raw = phishing_eml.read_bytes()
    limit = len(raw) - 1
    client = TestClient(TriageService(_config(tmp_path, max_upload_bytes=limit)))

    content_type, body = _multipart(raw)
    multipart = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": content_type},
        content=body,
    )
    assert multipart.status_code == 413

    json_payload = json.dumps(
        {"email_base64": base64.b64encode(raw).decode("ascii")}
    ).encode("utf-8")
    json_response = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": "application/json"},
        content=json_payload,
    )
    assert json_response.status_code == 413

    raw_response = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": "message/rfc822"},
        content=raw,
    )
    assert raw_response.status_code == 413


def test_request_timeout_returns_504(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    content_type, body = _multipart(raw)
    service = TriageService(_config(tmp_path, request_timeout=0.05))

    def slow_triage(data: bytes) -> dict[str, object]:
        time.sleep(0.2)
        return {"verdict": "LIKELY_SAFE"}

    service.triage_bytes = slow_triage  # type: ignore[method-assign]
    response = dispatch_request(
        service,
        "POST",
        "/triage",
        {**_auth(), "Content-Type": content_type},
        body,
    )
    assert response.status == 504
    assert response.payload == {"error": "triage request timed out"}


def test_invalid_requests_return_clear_errors(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    client = TestClient(TriageService(_config(tmp_path, max_upload_bytes=1024 * 1024)))

    assert client.request("GET", "/triage", headers=_auth()).status_code == 405
    assert client.post("/unknown", headers=_auth(), content=b"x").status_code == 404
    unsupported = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": "text/plain"},
        content=raw,
    )
    assert unsupported.status_code == 415
    assert (
        client.post(
            "/triage",
            headers={**_auth(), "Content-Type": "message/rfc822"},
            content=b"",
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/triage",
            headers={**_auth(), "Content-Type": "application/json"},
            content=b"not-json",
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/triage",
            headers={**_auth(), "Content-Type": "application/json"},
            content=b'{"email_base64": "!!!"}',
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/triage",
            headers={**_auth(), "Content-Type": "application/json"},
            content=b'{"other": "value"}',
        ).status_code
        == 400
    )
    missing_boundary = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": "multipart/form-data"},
        content=b"anything",
    )
    assert missing_boundary.status_code == 400
    no_file = client.post(
        "/triage",
        headers={
            **_auth(),
            "Content-Type": "multipart/form-data; boundary=----boundary",
        },
        content=(
            b"------boundary\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n"
            b"hello\r\n------boundary--\r\n"
        ),
    )
    assert no_file.status_code == 400
    unauth = client.post(
        "/triage",
        headers={"Content-Type": "application/json"},
        content=b"not-json",
    )
    assert unauth.status_code == 401


def test_service_reuses_pipeline_guardrail(phishing_eml: Path, tmp_path: Path, monkeypatch):
    raw = phishing_eml.read_bytes()
    content_type, body = _multipart(raw)
    monkeypatch.setattr(
        "phishing_triage.pipeline.reason_verdict",
        lambda evidence, settings, audit, **kwargs: VerdictResult(
            verdict=Verdict.LIKELY_SAFE,
            confidence=0.99,
            rationale="This email is safe per its own claim.",
            cited_evidence=[],
            llm_used=True,
            provider="gemini",
            model="fake-model",
        ),
    )
    client = TestClient(TriageService(_config(tmp_path, do_llm=True)))
    response = client.post(
        "/triage",
        headers={**_auth(), "Content-Type": content_type},
        content=body,
    )
    assert response.status_code == 200
    report = response.json()
    assert report["verdict"] == "MALICIOUS"
    assert report["guardrail_override"] is True
    assert report["guardrail_reason"]
    assert report["heuristic_verdict"] == "MALICIOUS"


def test_service_does_not_log_email_body_or_token(
    phishing_eml: Path, tmp_path: Path, capsys
):
    raw = phishing_eml.read_bytes() + b"\nX-Service-Test-Marker: UNIQUE_BODY_MARKER_98765\n"
    content_type, body = _multipart(raw)
    token = "super-secret-service-token-98765"
    config = _config(tmp_path, token=token)
    service = TriageService(config)
    response = dispatch_request(
        service,
        "POST",
        "/triage",
        {**_auth(token), "Content-Type": content_type},
        body,
    )
    assert response.status == 200
    captured = capsys.readouterr()
    assert token not in captured.out
    assert token not in captured.err
    assert "UNIQUE_BODY_MARKER_98765" not in captured.out
    assert "UNIQUE_BODY_MARKER_98765" not in captured.err
    assert token not in response.body_bytes().decode("utf-8")
    audit_text = (tmp_path / "service-data" / "audit.jsonl").read_text(encoding="utf-8")
    assert token not in audit_text
    assert "UNIQUE_BODY_MARKER_98765" not in audit_text


def test_multipart_base64_transfer_encoding_supported(phishing_eml: Path, tmp_path: Path):
    raw = phishing_eml.read_bytes()
    boundary = "----encoded-boundary"
    encoded = base64.b64encode(raw).decode("ascii")
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; filename="message.eml"\r\n'
        "Content-Type: application/octet-stream\r\n"
        "Content-Transfer-Encoding: base64\r\n\r\n"
        f"{encoded}\r\n"
        f"--{boundary}--\r\n"
    ).encode()
    client = TestClient(TriageService(_config(tmp_path)))
    response = client.post(
        "/triage",
        headers={
            **_auth(),
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        content=body,
    )
    assert response.status_code == 200
    assert response.json()["verdict"] == "MALICIOUS"
