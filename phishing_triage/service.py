"""Optional local HTTP service exposing the existing triage pipeline."""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import math
import os
import quopri
import re
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import Settings
from .detection_config import DetectionConfig, load_detection_config
from .pipeline import triage_file

SERVICE_TOKEN_ENV_VAR = "SERVICE_TOKEN"
SERVICE_HOST_ENV_VAR = "SERVICE_HOST"
SERVICE_PORT_ENV_VAR = "SERVICE_PORT"
SERVICE_MAX_UPLOAD_BYTES_ENV_VAR = "SERVICE_MAX_UPLOAD_BYTES"
SERVICE_REQUEST_TIMEOUT_ENV_VAR = "SERVICE_REQUEST_TIMEOUT"
DEFAULT_SERVICE_HOST = "127.0.0.1"
DEFAULT_SERVICE_PORT = 8000
DEFAULT_SERVICE_MAX_UPLOAD_BYTES = 5 * 1024 * 1024
DEFAULT_SERVICE_REQUEST_TIMEOUT = 30.0
_WIRE_BODY_OVERHEAD = 64 * 1024
_MULTIPART_FIELDS = (
    "file",
    "email",
    "eml",
    "upload",
    "message",
    "email_file",
    "eml_file",
)
_BASE64_FIELDS = (
    "email_base64",
    "eml_base64",
    "email",
    "eml",
    "content",
    "data",
    "raw",
    "base64",
    "body",
    "message",
)


class ServiceConfigError(ValueError):
    """Raised when service configuration is missing or invalid."""


class ServiceRequestError(Exception):
    """An HTTP request error with a client-safe message and status code."""

    def __init__(self, message: str, status: int | HTTPStatus = HTTPStatus.BAD_REQUEST) -> None:
        super().__init__(message)
        self.message = message
        self.status = int(status)


@dataclass(frozen=True)
class ServiceConfig:
    """Runtime configuration for the local HTTP triage service."""

    settings: Settings
    token: str
    host: str = DEFAULT_SERVICE_HOST
    port: int = DEFAULT_SERVICE_PORT
    max_upload_bytes: int = DEFAULT_SERVICE_MAX_UPLOAD_BYTES
    request_timeout: float = DEFAULT_SERVICE_REQUEST_TIMEOUT
    do_enrich: bool = True
    do_llm: bool = True
    redact_body: bool | None = None
    detection_config: DetectionConfig | None = None

    def validate(self) -> None:
        """Validate service settings before binding a socket."""
        if not isinstance(self.token, str) or not self.token.strip():
            raise ServiceConfigError(
                "SERVICE_TOKEN environment variable is required to start the service"
            )
        if not isinstance(self.host, str) or not self.host.strip():
            raise ServiceConfigError("service host must not be empty")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 0 <= self.port <= 65535:
            raise ServiceConfigError("service port must be between 0 and 65535")
        if self.max_upload_bytes <= 0:
            raise ServiceConfigError("max upload bytes must be greater than 0")
        if not math.isfinite(self.request_timeout) or self.request_timeout <= 0:
            raise ServiceConfigError("request timeout must be a positive number")


@dataclass
class ServiceResponse:
    """JSON response produced by the request dispatcher."""

    status: int
    payload: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)

    def body_bytes(self) -> bytes:
        return json.dumps(self.payload, indent=2, ensure_ascii=False).encode("utf-8")


def load_service_token() -> str:
    """Return SERVICE_TOKEN from the environment or raise a config error."""
    token = (os.getenv(SERVICE_TOKEN_ENV_VAR) or "").strip()
    if not token:
        raise ServiceConfigError(
            "SERVICE_TOKEN environment variable is required to start the service"
        )
    return token


def resolve_service_host(explicit: str | None = None) -> str:
    """Resolve the bind host, defaulting to loopback."""
    raw = explicit if explicit is not None else os.getenv(SERVICE_HOST_ENV_VAR)
    return raw.strip() if raw and raw.strip() else DEFAULT_SERVICE_HOST


def resolve_service_port(explicit: int | None = None) -> int:
    """Resolve and validate the service port."""
    if explicit is not None:
        value = explicit
    else:
        raw = os.getenv(SERVICE_PORT_ENV_VAR)
        if raw is None or not raw.strip():
            return DEFAULT_SERVICE_PORT
        try:
            value = int(raw.strip())
        except ValueError:
            raise ServiceConfigError(f"{SERVICE_PORT_ENV_VAR} must be an integer") from None
    if not 0 <= value <= 65535:
        raise ServiceConfigError("service port must be between 0 and 65535")
    return value


def resolve_service_max_upload_bytes(explicit: int | None = None) -> int:
    """Resolve and validate the upload size limit."""
    if explicit is not None:
        value = explicit
    else:
        raw = os.getenv(SERVICE_MAX_UPLOAD_BYTES_ENV_VAR)
        if raw is None or not raw.strip():
            return DEFAULT_SERVICE_MAX_UPLOAD_BYTES
        try:
            value = int(raw.strip())
        except ValueError:
            raise ServiceConfigError(
                f"{SERVICE_MAX_UPLOAD_BYTES_ENV_VAR} must be an integer"
            ) from None
    if value <= 0:
        raise ServiceConfigError("max upload bytes must be greater than 0")
    return value


def resolve_service_request_timeout(explicit: float | None = None) -> float:
    """Resolve and validate the per-request timeout in seconds."""
    if explicit is not None:
        value = explicit
    else:
        raw = os.getenv(SERVICE_REQUEST_TIMEOUT_ENV_VAR)
        if raw is None or not raw.strip():
            return DEFAULT_SERVICE_REQUEST_TIMEOUT
        try:
            value = float(raw.strip())
        except ValueError:
            raise ServiceConfigError(
                f"{SERVICE_REQUEST_TIMEOUT_ENV_VAR} must be a number"
            ) from None
    if not math.isfinite(value) or value <= 0:
        raise ServiceConfigError("request timeout must be a positive number")
    return value


def _wire_limit(max_upload_bytes: int) -> int:
    return max_upload_bytes * 2 + _WIRE_BODY_OVERHEAD


def _get_header(headers: Mapping[str, str] | Message, name: str) -> str | None:
    if isinstance(headers, Message):
        value = headers.get(name)
        return str(value) if value is not None else None
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value)
    return None


def is_authorized(headers: Mapping[str, str] | Message, expected_token: str) -> bool:
    """Check the Authorization header against the configured service token."""
    raw = _get_header(headers, "Authorization")
    if not raw or not expected_token:
        return False
    candidate = raw.strip()
    if candidate[:7].lower() == "bearer ":
        candidate = candidate[7:].strip()
    if not candidate:
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected_token.encode("utf-8"))


def _parse_content_type(value: str | None) -> tuple[str, dict[str, str]]:
    if not value or not value.strip():
        return "application/octet-stream", {}
    message = Message()
    message["content-type"] = value
    params = {
        str(key).lower(): str(param)
        for key, param in (message.get_params() or [])[1:]
        if param is not None
    }
    return message.get_content_type(), params


def _split_multipart_headers(content: bytes) -> tuple[bytes, bytes]:
    for separator, width in ((b"\r\n\r\n", 4), (b"\n\n", 2)):
        index = content.find(separator)
        if index != -1:
            return content[:index], content[index + width :]
    raise ServiceRequestError("invalid multipart part")


def _decode_multipart_part(header_bytes: bytes, part_body: bytes) -> bytes:
    try:
        header_message = BytesParser(policy=policy.default).parsebytes(
            header_bytes + b"\r\n\r\n"
        )
    except Exception:  # noqa: BLE001 - malformed part headers are a client error
        raise ServiceRequestError("invalid multipart upload") from None
    encoding = str(header_message.get("Content-Transfer-Encoding") or "").strip().lower()
    if encoding == "base64":
        cleaned = b"".join(part_body.split())
        if len(cleaned) % 4:
            cleaned += b"=" * (-len(cleaned) % 4)
        try:
            return base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError):
            raise ServiceRequestError("invalid base64 multipart part") from None
    if encoding == "quoted-printable":
        return quopri.decodestring(part_body)
    return part_body


def _extract_multipart_email(
    body: bytes, content_type_header: str, max_upload_bytes: int
) -> bytes:
    _, params = _parse_content_type(content_type_header)
    boundary = params.get("boundary")
    if not boundary:
        raise ServiceRequestError("multipart upload is missing a boundary")
    try:
        boundary_bytes = boundary.encode("latin-1")
    except UnicodeEncodeError:
        raise ServiceRequestError("invalid multipart boundary") from None
    delimiter_re = re.compile(
        rb"(?m)^--" + re.escape(boundary_bytes) + rb"(?P<close>--)?[ \t]*(?P<eol>\r?\n|$)"
    )
    matches = list(delimiter_re.finditer(body))
    if not matches:
        raise ServiceRequestError("invalid multipart upload")

    candidates: list[tuple[int, bytes]] = []
    for index, match in enumerate(matches):
        if match.group("close") is not None:
            break
        if index + 1 >= len(matches):
            raise ServiceRequestError("invalid multipart upload")
        next_match = matches[index + 1]
        part = body[match.end() : next_match.start()]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        elif part.endswith(b"\n"):
            part = part[:-1]
        header_bytes, part_body = _split_multipart_headers(part)
        try:
            header_message = BytesParser(policy=policy.default).parsebytes(
                header_bytes + b"\r\n\r\n"
            )
        except Exception:  # noqa: BLE001 - malformed part headers are a client error
            raise ServiceRequestError("invalid multipart upload") from None
        name = (
            str(header_message.get_param("name", header="content-disposition") or "")
            .strip()
            .lower()
        )
        filename = header_message.get_filename()
        if name in _MULTIPART_FIELDS:
            rank = _MULTIPART_FIELDS.index(name)
        elif filename:
            rank = len(_MULTIPART_FIELDS)
        else:
            continue
        candidates.append(
            (rank, _decode_multipart_part(header_bytes, part_body))
        )
    if not candidates:
        raise ServiceRequestError("multipart upload must include a .eml file field")
    candidates.sort(key=lambda item: item[0])
    payload = candidates[0][1]
    if not payload:
        raise ServiceRequestError("email content is empty")
    if len(payload) > max_upload_bytes:
        raise ServiceRequestError(
            f"upload exceeds maximum size of {max_upload_bytes} bytes",
            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
        )
    return payload


def _extract_json_email(body: bytes, max_upload_bytes: int) -> bytes:
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ServiceRequestError("invalid JSON body") from None
    if not isinstance(parsed, dict):
        raise ServiceRequestError("JSON body must be an object")
    encoded: str | None = None
    for key in _BASE64_FIELDS:
        value = parsed.get(key)
        if isinstance(value, str) and value.strip():
            encoded = value
            break
    if encoded is None:
        raise ServiceRequestError(
            "JSON body must include a base64-encoded email field such as email_base64"
        )
    if encoded[:5].lower() == "data:":
        comma = encoded.find(",")
        if comma != -1 and ";base64" in encoded[:comma].lower():
            encoded = encoded[comma + 1 :]
    cleaned = "".join(encoded.split())
    if not cleaned:
        raise ServiceRequestError("email content is empty")
    max_encoded_length = 4 * ((max_upload_bytes + 2) // 3)
    if len(cleaned) > max_encoded_length:
        raise ServiceRequestError(
            f"upload exceeds maximum size of {max_upload_bytes} bytes",
            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
        )
    if len(cleaned) % 4:
        cleaned += "=" * (-len(cleaned) % 4)
    try:
        payload = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        raise ServiceRequestError("invalid base64 email content") from None
    if not payload:
        raise ServiceRequestError("email content is empty")
    if len(payload) > max_upload_bytes:
        raise ServiceRequestError(
            f"upload exceeds maximum size of {max_upload_bytes} bytes",
            HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
        )
    return payload


class TriageService:
    """Runs uploaded email bytes through the existing triage pipeline."""

    def __init__(self, config: ServiceConfig) -> None:
        config.validate()
        self.config = config
        self.detection_config = config.detection_config or load_detection_config(
            config.settings.config_dir
        )

    def triage_bytes(self, data: bytes) -> dict[str, Any]:
        """Triage raw .eml bytes via a temporary file and delete it afterwards."""
        if not data:
            raise ServiceRequestError("email content is empty")
        if len(data) > self.config.max_upload_bytes:
            raise ServiceRequestError(
                f"upload exceeds maximum size of {self.config.max_upload_bytes} bytes",
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
        with tempfile.TemporaryDirectory(prefix="phishing-triage-upload-") as tmpdir:
            path = Path(tmpdir) / "upload.eml"
            path.write_bytes(data)
            report, _ = triage_file(
                path,
                self.config.settings,
                do_enrich=self.config.do_enrich,
                do_llm=self.config.do_llm,
                redact_body=self.config.redact_body,
                save_report=False,
                detection_config=self.detection_config,
            )
        return report

    def run_triage(self, data: bytes) -> dict[str, Any]:
        """Run triage in a worker thread and enforce the request timeout."""
        if not data:
            raise ServiceRequestError("email content is empty")
        if len(data) > self.config.max_upload_bytes:
            raise ServiceRequestError(
                f"upload exceeds maximum size of {self.config.max_upload_bytes} bytes",
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
        result: dict[str, Any] = {}
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                result["report"] = self.triage_bytes(data)
            except BaseException as exc:  # noqa: BLE001 - propagated to the request handler
                errors.append(exc)

        thread = threading.Thread(target=worker, name="triage-request", daemon=True)
        thread.start()
        thread.join(self.config.request_timeout)
        if thread.is_alive():
            raise ServiceRequestError(
                "triage request timed out", HTTPStatus.GATEWAY_TIMEOUT
            )
        if errors:
            exc = errors[0]
            if isinstance(exc, ServiceRequestError):
                raise exc
            raise ServiceRequestError(
                "triage failed", HTTPStatus.INTERNAL_SERVER_ERROR
            ) from None
        return result["report"]


def _response(
    status: int | HTTPStatus,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> ServiceResponse:
    return ServiceResponse(int(status), payload, dict(headers or {}))


def _error_response(
    status: int | HTTPStatus,
    message: str,
    headers: dict[str, str] | None = None,
) -> ServiceResponse:
    return _response(status, {"error": message}, headers)


def dispatch_request(
    service: TriageService,
    method: str,
    path: str,
    headers: Mapping[str, str] | Message,
    body: bytes = b"",
) -> ServiceResponse:
    """Authenticate, decode, and triage one request without network or filesystem side effects."""
    route = urlsplit(path).path
    if route != "/triage":
        return _error_response(HTTPStatus.NOT_FOUND, "not found")
    if method.upper() != "POST":
        return _error_response(
            HTTPStatus.METHOD_NOT_ALLOWED, "method not allowed", {"Allow": "POST"}
        )
    if not is_authorized(headers, service.config.token):
        return _error_response(
            HTTPStatus.UNAUTHORIZED, "unauthorized", {"WWW-Authenticate": "Bearer"}
        )
    try:
        if len(body) > _wire_limit(service.config.max_upload_bytes):
            raise ServiceRequestError(
                f"upload exceeds maximum size of {service.config.max_upload_bytes} bytes",
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
        if not body:
            raise ServiceRequestError("request body is empty")
        content_type_header = _get_header(headers, "Content-Type") or ""
        media_type, _ = _parse_content_type(content_type_header)
        if media_type == "multipart/form-data":
            email_bytes = _extract_multipart_email(
                body, content_type_header, service.config.max_upload_bytes
            )
        elif media_type == "application/json":
            email_bytes = _extract_json_email(body, service.config.max_upload_bytes)
        elif media_type in {"message/rfc822", "application/eml"}:
            if len(body) > service.config.max_upload_bytes:
                raise ServiceRequestError(
                    f"upload exceeds maximum size of {service.config.max_upload_bytes} bytes",
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                )
            email_bytes = body
        else:
            raise ServiceRequestError(
                "unsupported Content-Type; use multipart/form-data, application/json, "
                "or message/rfc822",
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
            )
        report = service.run_triage(email_bytes)
        return _response(HTTPStatus.OK, report)
    except ServiceRequestError as exc:
        return _error_response(exc.status, exc.message)
    except Exception:  # noqa: BLE001 - never expose request data or stack traces to clients
        return _error_response(HTTPStatus.INTERNAL_SERVER_ERROR, "triage failed")


class TriageRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for POST /triage; never logs bodies or headers."""

    protocol_version = "HTTP/1.1"
    server_version = "PhishingTriageService/0.1"
    sys_version = ""

    def setup(self) -> None:
        self.timeout = self.server.service.config.request_timeout  # type: ignore[attr-defined]
        super().setup()

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress access logs so request bodies, headers, and tokens are never logged."""
        return

    def do_POST(self) -> None:
        self._handle_request()

    def do_GET(self) -> None:
        self._handle_request()

    def do_PUT(self) -> None:
        self._handle_request()

    def do_PATCH(self) -> None:
        self._handle_request()

    def do_DELETE(self) -> None:
        self._handle_request()

    def do_OPTIONS(self) -> None:
        self._handle_request()

    def do_HEAD(self) -> None:
        self._handle_request()

    def _read_body(self, config: ServiceConfig) -> bytes:
        wire_limit = _wire_limit(config.max_upload_bytes)
        transfer_encoding = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in transfer_encoding:
            return self._read_chunked_body(wire_limit)
        length_header = self.headers.get("Content-Length")
        if length_header is None:
            raise ServiceRequestError(
                "Content-Length header is required", HTTPStatus.LENGTH_REQUIRED
            )
        try:
            length = int(length_header.strip())
        except ValueError:
            raise ServiceRequestError("invalid Content-Length header") from None
        if length < 0:
            raise ServiceRequestError("invalid Content-Length header")
        if length > wire_limit:
            raise ServiceRequestError(
                f"upload exceeds maximum size of {config.max_upload_bytes} bytes",
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
        body = self.rfile.read(length) if length else b""
        if len(body) != length:
            raise ServiceRequestError("incomplete request body")
        return body

    def _read_chunked_body(self, wire_limit: int) -> bytes:
        chunks = bytearray()
        while True:
            line = self.rfile.readline(65537)
            if not line or len(line) > 65536:
                raise ServiceRequestError("invalid chunked request body")
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                raise ServiceRequestError("invalid chunked request body") from None
            if size < 0:
                raise ServiceRequestError("invalid chunked request body")
            if size == 0:
                while True:
                    trailer = self.rfile.readline(65537)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                    if len(trailer) > 65536:
                        raise ServiceRequestError("invalid chunked request body")
                break
            if len(chunks) + size > wire_limit:
                raise ServiceRequestError(
                    "upload exceeds maximum size", HTTPStatus.REQUEST_ENTITY_TOO_LARGE
                )
            chunk = self.rfile.read(size)
            if len(chunk) != size:
                raise ServiceRequestError("incomplete request body")
            chunks.extend(chunk)
            if self.rfile.read(2) != b"\r\n":
                raise ServiceRequestError("invalid chunked request body")
        return bytes(chunks)

    def _handle_request(self) -> None:
        try:
            route = urlsplit(self.path).path
            service: TriageService = self.server.service  # type: ignore[attr-defined]
            if route != "/triage":
                response = _error_response(HTTPStatus.NOT_FOUND, "not found")
            elif self.command != "POST":
                response = _error_response(
                    HTTPStatus.METHOD_NOT_ALLOWED,
                    "method not allowed",
                    {"Allow": "POST"},
                )
            elif not is_authorized(self.headers, service.config.token):
                response = _error_response(
                    HTTPStatus.UNAUTHORIZED,
                    "unauthorized",
                    {"WWW-Authenticate": "Bearer"},
                )
            else:
                try:
                    body = self._read_body(service.config)
                except TimeoutError:
                    response = _error_response(
                        HTTPStatus.REQUEST_TIMEOUT, "request timed out"
                    )
                else:
                    response = dispatch_request(
                        service, self.command, self.path, self.headers, body
                    )
        except TimeoutError:
            response = _error_response(HTTPStatus.REQUEST_TIMEOUT, "request timed out")
        except Exception:  # noqa: BLE001 - never log request data or tracebacks
            response = _error_response(
                HTTPStatus.INTERNAL_SERVER_ERROR, "request failed"
            )
        self._send_response(response)

    def _send_response(self, response: ServiceResponse) -> None:
        body = response.body_bytes()
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body)),
            "Cache-Control": "no-store",
            "Connection": "close",
        }
        headers.update(response.headers)
        try:
            self.send_response(response.status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.close_connection = True


class TriageHTTPServer(ThreadingHTTPServer):
    """Threaded server carrying the triage service and config."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], service: TriageService) -> None:
        self.service = service
        super().__init__(server_address, TriageRequestHandler)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Suppress tracebacks that might contain request or response data."""
        return


def create_server(config: ServiceConfig) -> TriageHTTPServer:
    """Create the HTTP server without starting it."""
    service = TriageService(config)
    return TriageHTTPServer((config.host, config.port), service)
