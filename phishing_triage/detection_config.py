"""Validated loading and merging of YAML detection configuration."""

from __future__ import annotations

import copy
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from typing import Any

import yaml

CONFIG_ENV_VAR = "PHISHING_TRIAGE_CONFIG"
DEFAULT_CONFIG_DIR = Path(__file__).resolve().parent / "configs"
CONFIG_FILE_SUFFIXES = {".yaml", ".yml"}

WEIGHT_KEYS = frozenset(
    {
        "prompt_injection_attempt",
        "lookalike_domain",
        "display_name_impersonation",
        "missing_authentication_results",
        "dmarc_fail",
        "spf_fail",
        "dkim_fail",
        "reply_to_mismatch",
        "return_path_mismatch",
        "return_path_mismatch_authenticated",
        "display_name_spoofing",
        "display_name_spoofing_domain",
        "dangerous_attachment_type",
        "double_extension_attachment",
        "archive_attachment",
        "credential_form_in_body",
        "link_text_mismatch",
        "ip_literal_url",
        "punycode_url",
        "url_shortener",
        "suspicious_tld",
        "credential_keywords_in_url",
        "insecure_http_url",
        "excessive_subdomains",
        "social_engineering_language",
        "social_engineering_language_multiple",
        "urlhaus_exact_match",
        "urlhaus_host_match",
        "virustotal_malicious_engines",
        "virustotal_low_detections",
    }
)

_LIST_FIELDS = (
    "common_words",
    "allowlist_domains",
    "reserved_tlds",
    "email_delivery_domains",
    "trusted_email_service_domains",
    "tracking_domains",
    "shortener_domains",
    "suspicious_tlds",
    "dangerous_extensions",
    "archive_extensions",
    "double_extension_prefixes",
    "urgency_phrases",
    "credential_keywords",
    "injection_patterns",
)
_DOMAIN_LIST_FIELDS = frozenset(
    {
        "allowlist_domains",
        "email_delivery_domains",
        "trusted_email_service_domains",
        "tracking_domains",
        "shortener_domains",
    }
)
_TLD_LIST_FIELDS = frozenset({"reserved_tlds", "suspicious_tlds"})
_EXTENSION_LIST_FIELDS = frozenset(
    {"dangerous_extensions", "archive_extensions", "double_extension_prefixes"}
)
_LOWERCASE_LIST_FIELDS = frozenset(
    {
        "common_words",
        "urgency_phrases",
        "credential_keywords",
        "shortener_domains",
        "suspicious_tlds",
        "dangerous_extensions",
        "archive_extensions",
        "double_extension_prefixes",
    }
)
_CANONICAL_KEYS = frozenset(
    {
        "brands",
        *_LIST_FIELDS,
        "digit_substitutions",
        "letter_substitutions",
        "thresholds",
        "weights",
        "min_malicious_engines",
        "min_suspicious_engines",
    }
)
_KEY_ALIASES = {
    "suspicious_threshold": "suspicious_threshold",
    "malicious_threshold": "malicious_threshold",
    "score_weights": "weights",
    "scoring": "scoring",
}
_FIELD_ALIASES = {
    "allowlist": "allowlist_domains",
    "reserved_domains": "reserved_tlds",
    "trusted_email_services": "trusted_email_service_domains",
    "trusted_email_domains": "trusted_email_service_domains",
    "urgency_keywords": "urgency_phrases",
    "credential_terms": "credential_keywords",
    "finding_weights": "weights",
    "vt_malicious_engine_threshold": "min_malicious_engines",
    "vt_malicious_threshold": "min_malicious_engines",
    "virustotal_malicious_threshold": "min_malicious_engines",
    "virustotal_malicious_engine_threshold": "min_malicious_engines",
    "email_delivery": "email_delivery_domains",
}
_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_TLD_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_EXT_RE = re.compile(r"^[a-z0-9]+$")


class ConfigError(ValueError):
    """Raised when a detection config file is missing, malformed, or invalid."""


@dataclass(frozen=True)
class BrandEntry:
    """One protected brand with display-name keywords and real domains."""

    name: str
    keywords: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class DetectionConfig:
    """Immutable detection rules and scoring settings loaded from YAML."""

    brands: tuple[BrandEntry, ...] = ()
    common_words: frozenset[str] = frozenset()
    allowlist_domains: frozenset[str] = frozenset()
    reserved_tlds: frozenset[str] = frozenset()
    email_delivery_domains: frozenset[str] = frozenset()
    trusted_email_service_domains: frozenset[str] = frozenset()
    tracking_domains: frozenset[str] = frozenset()
    shortener_domains: frozenset[str] = frozenset()
    suspicious_tlds: frozenset[str] = frozenset()
    dangerous_extensions: frozenset[str] = frozenset()
    archive_extensions: frozenset[str] = frozenset()
    double_extension_prefixes: tuple[str, ...] = ()
    urgency_phrases: tuple[str, ...] = ()
    credential_keywords: tuple[str, ...] = ()
    injection_patterns: tuple[str, ...] = ()
    digit_substitutions: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    letter_substitutions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    suspicious_threshold: int = 20
    malicious_threshold: int = 60
    min_malicious_engines: int = 5
    min_suspicious_engines: int = 5
    weights: Mapping[str, int] = field(default_factory=lambda: MappingProxyType({}))

    @property
    def vt_malicious_engine_threshold(self) -> int:
        """Backward-compatible alias for min_malicious_engines."""
        return self.min_malicious_engines

    def __post_init__(self) -> None:
        if self.min_malicious_engines < 2:
            default_threshold = load_detection_config().min_malicious_engines
            object.__setattr__(self, "min_malicious_engines", default_threshold)
        if self.min_suspicious_engines < 1:
            default_threshold = load_detection_config().min_suspicious_engines
            object.__setattr__(self, "min_suspicious_engines", default_threshold)
        if self.weights and self.brands and self.credential_keywords:
            return
        defaults = load_detection_config()
        for name in (
            "brands",
            "common_words",
            "allowlist_domains",
            "reserved_tlds",
            "email_delivery_domains",
            "trusted_email_service_domains",
            "tracking_domains",
            "shortener_domains",
            "suspicious_tlds",
            "dangerous_extensions",
            "archive_extensions",
            "double_extension_prefixes",
            "urgency_phrases",
            "credential_keywords",
            "injection_patterns",
            "digit_substitutions",
            "letter_substitutions",
            "weights",
        ):
            if not getattr(self, name):
                object.__setattr__(self, name, getattr(defaults, name))
        if self.suspicious_threshold <= 0:
            object.__setattr__(self, "suspicious_threshold", defaults.suspicious_threshold)
        if self.malicious_threshold <= 0:
            object.__setattr__(self, "malicious_threshold", defaults.malicious_threshold)


# Backwards-compatible name for callers that only used the brand subset.
BrandConfig = DetectionConfig


def _error(source: str, message: str) -> ConfigError:
    return ConfigError(f"{source}: {message}")


def _require_string(value: Any, field_name: str, source: str) -> str:
    if not isinstance(value, str):
        raise _error(source, f"{field_name} must be a string")
    cleaned = value.strip()
    if not cleaned:
        raise _error(source, f"{field_name} must not be empty")
    return cleaned


def _normalize_string_list(
    value: Any,
    field_name: str,
    source: str,
    *,
    lowercase: bool = False,
) -> list[str]:
    if not isinstance(value, list):
        raise _error(source, f"{field_name} must be a list of strings")
    normalized: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise _error(source, f"{field_name}[{index}] must be a string")
        cleaned = item.strip()
        if not cleaned:
            raise _error(source, f"{field_name}[{index}] must not be empty")
        if lowercase:
            cleaned = cleaned.lower()
        if cleaned in seen:
            continue
        seen.add(cleaned)
        normalized.append(cleaned)
    return normalized


def _normalize_domains(value: Any, field_name: str, source: str) -> list[str]:
    raw_items = _normalize_string_list(value, field_name, source, lowercase=True)
    normalized: list[str] = []
    for item in raw_items:
        domain = item.strip(".")
        if not _DOMAIN_RE.fullmatch(domain):
            raise _error(source, f"{field_name} contains an invalid domain: {item!r}")
        normalized.append(domain)
    return normalized


def _normalize_tlds(value: Any, field_name: str, source: str) -> list[str]:
    raw_items = _normalize_string_list(value, field_name, source, lowercase=True)
    normalized: list[str] = []
    for item in raw_items:
        tld = item.strip(".")
        if not tld or not _TLD_RE.fullmatch(tld):
            raise _error(source, f"{field_name} contains an invalid TLD: {item!r}")
        normalized.append(tld)
    return normalized


def _normalize_extensions(value: Any, field_name: str, source: str) -> list[str]:
    if not isinstance(value, list):
        raise _error(source, f"{field_name} must be a list of strings")
    normalized: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str):
            raise _error(source, f"{field_name}[{index}] must be a string")
        extension = item.strip().lower().lstrip(".")
        if not extension or not _EXT_RE.fullmatch(extension):
            raise _error(
                source,
                f"{field_name}[{index}] is not a valid extension: {item!r}",
            )
        if extension not in seen:
            seen.add(extension)
            normalized.append(extension)
    return normalized


def _normalize_brand_entry(entry: Any, index: int, source: str) -> dict[str, Any]:
    field_name = f"brands[{index}]"
    if not isinstance(entry, dict):
        raise _error(
            source,
            f"{field_name} must be a mapping with 'name', 'keywords', and 'domains'",
        )
    unknown = set(entry) - {"name", "keywords", "domains"}
    if unknown:
        raise _error(
            source,
            f"{field_name} has unknown key(s): {', '.join(sorted(map(str, unknown)))}",
        )
    name = _require_string(entry.get("name"), f"{field_name}.name", source)
    keywords_raw = entry.get("keywords", [])
    keywords = _normalize_string_list(
        keywords_raw, f"{field_name}.keywords", source, lowercase=True
    )
    if "domains" not in entry:
        raise _error(source, f"{field_name}.domains is required")
    domains = _normalize_domains(entry.get("domains"), f"{field_name}.domains", source)
    if not domains:
        raise _error(source, f"{field_name}.domains must contain at least one domain")
    return {"name": name, "keywords": keywords, "domains": domains}


def _normalize_brands(value: Any, source: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise _error(source, "brands must be a list of brand mappings")
    normalized: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for index, entry in enumerate(value):
        brand = _normalize_brand_entry(entry, index, source)
        key = brand["name"].lower()
        if key in seen_names:
            raise _error(source, f"brands contains duplicate brand name: {brand['name']!r}")
        seen_names.add(key)
        normalized.append(brand)
    return normalized


def _normalize_mapping_keys(value: Any, field_name: str, source: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _error(source, f"{field_name} must be a mapping")
    normalized: dict[str, Any] = {}
    for key, item in value.items():
        if isinstance(key, bool) or not isinstance(key, (str, int)):
            raise _error(source, f"{field_name} keys must be strings")
        key_text = str(key).strip().lower()
        if not key_text:
            raise _error(source, f"{field_name} keys must not be empty")
        normalized[key_text] = item
    return normalized


def _normalize_substitutions(
    value: Any,
    source: str,
) -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
    if not isinstance(value, dict):
        raise _error(
            source,
            "lookalike substitutions must be a mapping with "
            "'digit_substitutions' and/or 'letter_substitutions'",
        )
    unknown = set(value) - {"digit_substitutions", "letter_substitutions"}
    if unknown:
        raise _error(
            source,
            f"unknown lookalike substitution key(s): {', '.join(sorted(map(str, unknown)))}",
        )
    digits: dict[str, tuple[str, ...]] = {}
    if "digit_substitutions" in value:
        mapping = _normalize_mapping_keys(
            value["digit_substitutions"], "digit_substitutions", source
        )
        for key, item in mapping.items():
            if len(key) != 1:
                raise _error(
                    source,
                    f"digit_substitutions key {key!r} must be a single character",
                )
            replacements = (
                [item]
                if isinstance(item, str)
                else _normalize_string_list(
                    item, f"digit_substitutions[{key!r}]", source, lowercase=True
                )
            )
            if not replacements:
                raise _error(
                    source,
                    f"digit_substitutions[{key!r}] must contain at least one replacement",
                )
            digits[key] = tuple(replacements)
    letters: dict[str, str] = {}
    if "letter_substitutions" in value:
        mapping = _normalize_mapping_keys(
            value["letter_substitutions"], "letter_substitutions", source
        )
        for key, item in mapping.items():
            if not key:
                raise _error(source, "letter_substitutions keys must not be empty")
            if not isinstance(item, str):
                raise _error(
                    source,
                    f"letter_substitutions[{key!r}] must be a string",
                )
            replacement = item.strip().lower()
            if not replacement:
                raise _error(
                    source,
                    f"letter_substitutions[{key!r}] must not be empty",
                )
            letters[key] = replacement
    return digits, letters


def _normalize_thresholds(value: Any, source: str, field_name: str = "thresholds") -> dict[str, int]:
    if not isinstance(value, dict):
        raise _error(source, f"{field_name} must be a mapping with 'suspicious' and 'malicious'")
    aliases = {
        "suspicious": "suspicious",
        "malicious": "malicious",
        "suspicious_threshold": "suspicious",
        "malicious_threshold": "malicious",
    }
    normalized: dict[str, int] = {}
    for raw_key, item in value.items():
        key = aliases.get(str(raw_key).strip().lower())
        if key is None:
            raise _error(
                source,
                f"{field_name} has unknown key {raw_key!r}; allowed keys: suspicious, malicious",
            )
        if isinstance(item, bool) or not isinstance(item, int):
            raise _error(source, f"{field_name}.{key} must be a positive integer")
        if item <= 0:
            raise _error(source, f"{field_name}.{key} must be a positive integer")
        normalized[key] = item
    return normalized


def _normalize_weights(value: Any, source: str, field_name: str = "weights") -> dict[str, int]:
    mapping = _normalize_mapping_keys(value, field_name, source)
    unknown = set(mapping) - WEIGHT_KEYS
    if unknown:
        raise _error(
            source,
            f"unknown weight key(s) in {field_name}: {', '.join(sorted(unknown))}",
        )
    normalized: dict[str, int] = {}
    for key, item in mapping.items():
        if isinstance(item, bool) or not isinstance(item, int):
            raise _error(source, f"{field_name}.{key} must be a non-negative integer")
        if item < 0:
            raise _error(source, f"{field_name}.{key} must be a non-negative integer")
        normalized[key] = item
    return normalized


def _normalize_partial(raw: dict[str, Any], source: str) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in raw.items():
        if not isinstance(key, str):
            raise _error(source, "top-level config keys must be strings")
        if key not in _CANONICAL_KEYS and key not in _KEY_ALIASES and key not in _FIELD_ALIASES:
            raise _error(
                source,
                f"unknown config key: {key!r} (see docs/CONFIGURATION.md for supported keys)",
            )
        field = _FIELD_ALIASES.get(key, key)
        if field == "brands":
            normalized["brands"] = _normalize_brands(value, source)
        elif field in _DOMAIN_LIST_FIELDS:
            normalized[field] = _normalize_domains(value, field, source)
        elif field in _TLD_LIST_FIELDS:
            normalized[field] = _normalize_tlds(value, field, source)
        elif field in _EXTENSION_LIST_FIELDS:
            normalized[field] = _normalize_extensions(value, field, source)
        elif field == "injection_patterns":
            patterns = _normalize_string_list(value, field, source)
            for index, pattern in enumerate(patterns):
                try:
                    re.compile(pattern, re.IGNORECASE)
                except re.error as exc:
                    raise _error(
                        source,
                        f"injection_patterns[{index}] is not a valid regular expression: {exc}",
                    ) from exc
            normalized[field] = patterns
        elif field in _LIST_FIELDS:
            normalized[field] = _normalize_string_list(
                value, field, source, lowercase=field in _LOWERCASE_LIST_FIELDS
            )
        elif field == "digit_substitutions":
            digits, _ = _normalize_substitutions(
                {"digit_substitutions": value}, source
            )
            normalized["digit_substitutions"] = digits
        elif field == "letter_substitutions":
            _, letters = _normalize_substitutions(
                {"letter_substitutions": value}, source
            )
            normalized["letter_substitutions"] = letters
        elif field == "thresholds":
            normalized["thresholds"] = _normalize_thresholds(value, source)
        elif field == "min_malicious_engines":
            if isinstance(value, bool) or not isinstance(value, int) or value < 2:
                raise _error(source, "min_malicious_engines must be an integer >= 2")
            normalized[field] = value
        elif field == "min_suspicious_engines":
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise _error(source, "min_suspicious_engines must be an integer >= 1")
            normalized[field] = value
        elif key in {"suspicious_threshold", "malicious_threshold"}:
            normalized.setdefault("thresholds", {})
            normalized["thresholds"][key.split("_", 1)[0]] = _normalize_thresholds(
                {key: value}, source, field_name=key
            )[key.split("_", 1)[0]]
        elif field in {"weights", "score_weights"}:
            normalized["weights"] = _normalize_weights(value, source, field_name=key)
        elif field == "scoring":
            if not isinstance(value, dict):
                raise _error(source, "scoring must be a mapping with 'thresholds' and/or 'weights'")
            unknown = set(value) - {"thresholds", "weights", "score_weights"}
            if unknown:
                raise _error(
                    source,
                    f"scoring has unknown key(s): {', '.join(sorted(map(str, unknown)))}",
                )
            if "thresholds" in value:
                normalized.setdefault("thresholds", {}).update(
                    _normalize_thresholds(value["thresholds"], source, field_name="scoring.thresholds")
                )
            if "weights" in value:
                normalized["weights"] = _normalize_weights(
                    value["weights"], source, field_name="scoring.weights"
                )
            if "score_weights" in value:
                normalized["weights"] = _normalize_weights(
                    value["score_weights"], source, field_name="scoring.score_weights"
                )
    return normalized


def _read_mapping(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise _error(str(path), f"cannot read config file: {exc}") from exc
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise _error(str(path), f"invalid YAML: {exc}") from exc
    if raw is None:
        raise _error(str(path), "config file is empty; expected a YAML mapping")
    if not isinstance(raw, dict):
        raise _error(str(path), "top level of a config file must be a YAML mapping")
    if any(not isinstance(key, str) for key in raw):
        raise _error(str(path), "top-level config keys must be strings")
    return raw


def _ordered_union(base: list[str], incoming: list[str]) -> list[str]:
    result = list(base)
    seen = set(base)
    for item in incoming:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _merge_brands(
    base: list[dict[str, Any]],
    incoming: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    result = [
        {
            "name": item["name"],
            "keywords": list(item["keywords"]),
            "domains": list(item["domains"]),
        }
        for item in base
    ]
    by_name = {item["name"].lower(): item for item in result}
    for item in incoming:
        key = item["name"].lower()
        existing = by_name.get(key)
        if existing is None:
            new_item = {
                "name": item["name"],
                "keywords": list(item["keywords"]),
                "domains": list(item["domains"]),
            }
            result.append(new_item)
            by_name[key] = new_item
            continue
        existing["keywords"] = _ordered_union(existing["keywords"], item["keywords"])
        existing["domains"] = _ordered_union(existing["domains"], item["domains"])
    return result


def _merge_partial(merged: dict[str, Any], partial: dict[str, Any]) -> None:
    for key, value in partial.items():
        if key == "brands":
            merged["brands"] = _merge_brands(merged.get("brands", []), value)
        elif key in {"digit_substitutions", "letter_substitutions"}:
            target = merged.setdefault(key, {})
            target.update(value)
        elif key in {"thresholds", "weights"}:
            merged.setdefault(key, {}).update(value)
        elif key in {"min_malicious_engines", "min_suspicious_engines"}:
            merged[key] = value
        else:
            merged[key] = _ordered_union(merged.get(key, []), value)


@lru_cache(maxsize=1)
def _defaults_raw() -> dict[str, Any]:
    if not DEFAULT_CONFIG_DIR.is_dir():
        raise ConfigError(f"bundled config directory not found: {DEFAULT_CONFIG_DIR}")
    files = sorted(
        path
        for path in DEFAULT_CONFIG_DIR.iterdir()
        if path.is_file() and path.suffix.lower() in CONFIG_FILE_SUFFIXES
    )
    if not files:
        raise ConfigError(f"no bundled YAML config files found in {DEFAULT_CONFIG_DIR}")
    merged: dict[str, Any] = {}
    for path in files:
        partial = _normalize_partial(_read_mapping(path), str(path))
        _merge_partial(merged, partial)
    return merged


def _build_config(raw: dict[str, Any], source: str) -> DetectionConfig:
    required_sections = {
        "brands",
        *_LIST_FIELDS,
        "digit_substitutions",
        "letter_substitutions",
        "thresholds",
        "weights",
        "min_malicious_engines",
        "min_suspicious_engines",
    }
    missing = sorted(required_sections - set(raw))
    if missing:
        raise _error(source, f"missing required config section(s): {', '.join(missing)}")
    suspicious = int(raw["thresholds"].get("suspicious", 0))
    malicious = int(raw["thresholds"].get("malicious", 0))
    if suspicious <= 0 or malicious <= 0:
        raise _error(
            source,
            "thresholds.suspicious and thresholds.malicious must both be specified",
        )
    if suspicious >= malicious:
        raise _error(
            source,
            f"malicious threshold ({malicious}) must be greater than suspicious threshold "
            f"({suspicious})",
        )
    min_malicious_engines = int(raw["min_malicious_engines"])
    if min_malicious_engines < 2:
        raise _error(source, "min_malicious_engines must be an integer >= 2")
    min_suspicious_engines = int(raw["min_suspicious_engines"])
    if min_suspicious_engines < 1:
        raise _error(source, "min_suspicious_engines must be an integer >= 1")
    weights = dict(raw["weights"])
    missing_weights = sorted(WEIGHT_KEYS - set(weights))
    if missing_weights:
        raise _error(source, f"missing weight key(s): {', '.join(missing_weights)}")
    brands = tuple(
        BrandEntry(
            name=item["name"],
            keywords=tuple(item["keywords"]),
            domains=tuple(item["domains"]),
        )
        for item in raw["brands"]
    )
    return DetectionConfig(
        brands=brands,
        common_words=frozenset(raw["common_words"]),
        allowlist_domains=frozenset(raw["allowlist_domains"]),
        reserved_tlds=frozenset(raw["reserved_tlds"]),
        email_delivery_domains=frozenset(raw["email_delivery_domains"]),
        trusted_email_service_domains=frozenset(raw["trusted_email_service_domains"]),
        tracking_domains=frozenset(raw["tracking_domains"]),
        shortener_domains=frozenset(raw["shortener_domains"]),
        suspicious_tlds=frozenset(raw["suspicious_tlds"]),
        dangerous_extensions=frozenset(raw["dangerous_extensions"]),
        archive_extensions=frozenset(raw["archive_extensions"]),
        double_extension_prefixes=tuple(raw["double_extension_prefixes"]),
        urgency_phrases=tuple(raw["urgency_phrases"]),
        credential_keywords=tuple(raw["credential_keywords"]),
        injection_patterns=tuple(raw["injection_patterns"]),
        digit_substitutions=MappingProxyType(
            {key: tuple(value) for key, value in raw["digit_substitutions"].items()}
        ),
        letter_substitutions=MappingProxyType(dict(raw["letter_substitutions"])),
        suspicious_threshold=suspicious,
        malicious_threshold=malicious,
        min_malicious_engines=min_malicious_engines,
        min_suspicious_engines=min_suspicious_engines,
        weights=MappingProxyType({key: int(value) for key, value in weights.items()}),
    )


def _resolve_config_dir(config_dir: str | Path | None) -> Path | None:
    if config_dir is not None:
        return Path(config_dir).expanduser()
    env_value = os.environ.get(CONFIG_ENV_VAR, "").strip()
    if env_value:
        return Path(env_value).expanduser()
    return None


def load_detection_config(config_dir: str | Path | None = None) -> DetectionConfig:
    """Load bundled defaults, optionally merged with YAML files from a config directory.

    If ``config_dir`` is omitted, ``PHISHING_TRIAGE_CONFIG`` is honored when set.
    User files merge with defaults: list fields are additive, brands merge by name,
    substitution maps merge by key, and thresholds/weights override individual values.
    """
    directory = _resolve_config_dir(config_dir)
    raw = copy.deepcopy(_defaults_raw())
    if directory is None:
        return _build_config(raw, "bundled defaults")
    if not directory.exists():
        raise ConfigError(f"config directory not found: {directory}")
    if not directory.is_dir():
        raise ConfigError(f"config path is not a directory: {directory}")
    files = sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and path.suffix.lower() in CONFIG_FILE_SUFFIXES
    )
    for path in files:
        partial = _normalize_partial(_read_mapping(path), str(path))
        _merge_partial(raw, partial)
    return _build_config(raw, str(directory))


def load_brand_config(path: str | Path | None = None) -> DetectionConfig:
    """Load lookalike config; explicit JSON/YAML paths replace brands/common words.

    The legacy single-file form (for example ``brands.json``) keeps its historical
    behavior of replacing the bundled brand list and common-word list with the
    supplied file's lists. Other settings inherit the bundled defaults.
    """
    if path is None:
        return load_detection_config()
    config_path = Path(path).expanduser()
    if config_path.is_dir():
        return load_detection_config(config_path)
    partial = _normalize_partial(_read_mapping(config_path), str(config_path))
    raw = copy.deepcopy(_defaults_raw())
    raw["brands"] = partial.get("brands", [])
    raw["common_words"] = partial.get("common_words", [])
    for key, value in partial.items():
        if key in {"brands", "common_words"}:
            continue
        _merge_partial(raw, {key: value})
    return _build_config(raw, str(config_path))
