"""Evaluate the phishing triage pipeline on labeled .eml samples.

Runs three modes (heuristics only, heuristics + enrichment, full pipeline with
the LLM), compares them, prints a confusion matrix and metrics, lists every
misclassified email with the evidence behind its verdict, and writes a
markdown report to eval/results_<date>.md.

VirusTotal free-tier limits (4 requests/minute, 500/day) are enforced, results
are cached in SQLite, and completed evaluations are checkpointed so a quota
stop can be resumed without losing progress.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from phishing_triage.audit import AuditLogger
from phishing_triage.cache import Store
from phishing_triage.config import Settings, load_settings
from phishing_triage.defang import defang_domain
from phishing_triage.enrichment.urlhaus import UrlhausClient
from phishing_triage.enrichment.virustotal import VirusTotalClient
from phishing_triage.ioc import registered_domain
from phishing_triage.models import EnrichmentResult
from phishing_triage.pipeline import triage_file

EVAL_DIR = Path(__file__).resolve().parent
DEFAULT_LABELS = EVAL_DIR / "labels.csv"
DEFAULT_PRIVATE_LABELS = EVAL_DIR / "labels.private.csv"
DEFAULT_SAMPLES_DIR = REPO_ROOT / "samples"
DEFAULT_DB = EVAL_DIR / "eval.sqlite"
DEFAULT_CHECKPOINT = EVAL_DIR / "checkpoint.json"
DEFAULT_AUDIT_LOG = REPO_ROOT / "reports" / "eval_audit.jsonl"

MODE_HEURISTICS = "heuristics_only"
MODE_ENRICHMENT = "heuristics_enrichment"
MODE_LLM = "full_llm"
MODE_TITLES = {
    MODE_HEURISTICS: "Heuristics only",
    MODE_ENRICHMENT: "Heuristics + enrichment",
    MODE_LLM: "Full pipeline (LLM)",
}

VT_FREE_TIER_PER_MINUTE = 4
VT_FREE_TIER_PER_DAY = 500

MODEL_ALIASES = {
    "flash": "gemini-3.5-flash",
    "flash-lite": "gemini-3.5-flash-lite",
}


class QuotaExceeded(Exception):
    """Raised when VirusTotal's rate limit or daily quota stops evaluation."""


class OfflineProvider:
    """Provider stand-in for --offline: cache hits work, misses skip without network."""

    def __init__(self, provider: str) -> None:
        self.provider = provider

    def _skipped(self, indicator_type: str, indicator: str) -> EnrichmentResult:
        return EnrichmentResult(
            provider=self.provider,
            indicator_type=indicator_type,
            indicator=indicator,
            status="skipped",
            malicious=False,
            summary="offline: network calls skipped",
        )

    def lookup_url(self, url: str) -> EnrichmentResult:
        return self._skipped("url", url)

    def lookup_domain(self, domain: str) -> EnrichmentResult:
        return self._skipped("domain", domain)

    def lookup_ip(self, ip: str) -> EnrichmentResult:
        return self._skipped("ip", ip)

    def lookup_file_hash(self, sha256: str) -> EnrichmentResult:
        return self._skipped("sha256", sha256)

    def lookup_host(self, host: str) -> EnrichmentResult:
        return self._skipped("host", host)

    def lookup_payload(self, sha256: str) -> EnrichmentResult:
        return self._skipped("sha256", sha256)


class Checkpoint:
    """JSON progress/checkpoint store supporting atomic saves and resume."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.data: dict[str, Any] = {
            "completed": {},
            "vt_quota": {"date": "", "count": 0},
        }
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if not isinstance(loaded, dict):
            return
        completed = loaded.get("completed")
        if isinstance(completed, dict):
            self.data["completed"] = completed
        quota = loaded.get("vt_quota")
        if isinstance(quota, dict):
            self.data["vt_quota"] = {
                "date": str(quota.get("date", "")),
                "count": int(quota.get("count") or 0),
            }

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_name(self.path.name + ".tmp")
        tmp_path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp_path, self.path)

    def get(self, key: str) -> dict[str, Any] | None:
        value = self.data["completed"].get(key)
        return value if isinstance(value, dict) else None

    def put(self, key: str, snapshot: dict[str, Any]) -> None:
        self.data["completed"][key] = snapshot
        self.save()

    def clear_completed(self) -> None:
        self.data["completed"] = {}
        self.save()

    def quota_count(self, day: str) -> int:
        quota = self.data.get("vt_quota") or {}
        if quota.get("date") != day:
            return 0
        return int(quota.get("count") or 0)

    def set_quota_count(self, day: str, count: int) -> None:
        self.data["vt_quota"] = {"date": day, "count": int(count)}
        self.save()


class EvalRateLimiter:
    """Enforce VirusTotal free-tier limits (4/min, 500/day) with persisted day count."""

    def __init__(
        self,
        checkpoint: Checkpoint,
        *,
        per_minute: int = VT_FREE_TIER_PER_MINUTE,
        per_day: int = VT_FREE_TIER_PER_DAY,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.checkpoint = checkpoint
        self.per_minute = per_minute
        self.per_day = per_day
        self._clock = clock
        self._sleep = sleep
        self._recent: list[float] = []

    def acquire(self) -> None:
        now = self._clock()
        day = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%d")
        used_today = self.checkpoint.quota_count(day)
        if used_today >= self.per_day:
            raise QuotaExceeded(
                f"VirusTotal daily limit reached ({self.per_day} requests/day); "
                "progress saved, re-run to resume"
            )
        if len(self._recent) >= self.per_minute:
            oldest = min(self._recent)
            wait = 60.0 - (now - oldest)
            if wait > 0:
                self._sleep(wait)
                now = max(self._clock(), oldest + 60.0)
        self._recent = [ts for ts in self._recent if now - ts < 60.0]
        self._recent.append(now)
        self.checkpoint.set_quota_count(day, used_today + 1)


class RateLimitedVtClient:
    """Wrap VirusTotalClient to enforce free-tier limits and surface quota stops."""

    def __init__(self, inner: Any, limiter: EvalRateLimiter) -> None:
        self._inner = inner
        self._limiter = limiter

    def _call(self, method: str, value: str) -> EnrichmentResult:
        self._limiter.acquire()
        result = getattr(self._inner, method)(value)
        if result.status == "error":
            summary = result.summary.lower()
            if "429" in summary or "rate limit" in summary or "quota" in summary:
                raise QuotaExceeded(
                    f"VirusTotal rate limit/quota response: {result.summary}; "
                    "progress saved, re-run to resume"
                )
        return result

    def lookup_url(self, url: str) -> EnrichmentResult:
        return self._call("lookup_url", url)

    def lookup_domain(self, domain: str) -> EnrichmentResult:
        return self._call("lookup_domain", domain)

    def lookup_ip(self, ip: str) -> EnrichmentResult:
        return self._call("lookup_ip", ip)

    def lookup_file_hash(self, sha256: str) -> EnrichmentResult:
        return self._call("lookup_file_hash", sha256)


def discover_samples(samples_dir: str | Path) -> tuple[list[Path], dict[str, int]]:
    """Recursively find .eml files under samples_dir and count them per folder."""
    root = Path(samples_dir)
    if not root.is_dir():
        raise ValueError(f"samples directory not found: {root}")
    files = sorted(
        (path for path in root.rglob("*") if path.is_file() and path.suffix.lower() == ".eml"),
        key=lambda path: path.relative_to(root).as_posix(),
    )
    folder_counts: dict[str, int] = {}
    for path in files:
        folder = path.relative_to(root).parent.as_posix()
        folder_counts[folder] = folder_counts.get(folder, 0) + 1
    return files, folder_counts


def folder_count_lines(samples_dir: str | Path, folder_counts: dict[str, int]) -> list[str]:
    """Format per-folder sample counts, including samples/ and samples/private/."""
    root_name = Path(samples_dir).name or str(samples_dir)
    folders = sorted(set(folder_counts) | {".", "private"}, key=lambda f: (f != ".", f))
    lines = ["Email files found per folder:"]
    for folder in folders:
        display = f"{root_name}/" if folder == "." else f"{root_name}/{folder}/"
        lines.append(f"  {display}: {folder_counts.get(folder, 0)}")
    return lines


def _read_label_rows(
    labels_path: Path,
    resolve: Callable[[str], tuple[Path | None, bool]],
) -> tuple[dict[Path, str], list[str], list[str]]:
    labels: dict[Path, str] = {}
    missing_labelled: list[str] = []
    ambiguous_labelled: list[str] = []
    with labels_path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or not {"filename", "label"} <= set(reader.fieldnames):
            raise ValueError("labels CSV must contain filename,label columns")
        for row in reader:
            filename = (row.get("filename") or "").strip()
            if not filename:
                continue
            label = (row.get("label") or "").strip().lower()
            if label not in {"phishing", "legit"}:
                raise ValueError(
                    f"invalid label {label!r} for {filename}; expected 'phishing' or 'legit'"
                )
            path, ambiguous = resolve(filename)
            if path is None:
                if ambiguous:
                    ambiguous_labelled.append(filename)
                else:
                    missing_labelled.append(filename)
                continue
            labels[path] = label
    return labels, missing_labelled, ambiguous_labelled


def load_labels(
    labels_path: str | Path,
    samples_dir: str | Path,
    private_labels_path: str | Path | None = None,
) -> list[tuple[Path, str]]:
    """Load public labels plus optional private labels, validating public files strictly."""
    labels_path = Path(labels_path)
    sample_files, _ = discover_samples(samples_dir)
    root = Path(samples_dir)
    by_relative = {
        path.relative_to(root).as_posix(): path for path in sample_files
    }
    by_basename: dict[str, list[Path]] = {}
    for path in sample_files:
        by_basename.setdefault(path.name, []).append(path)
    root_name = root.name

    def resolve(filename: str) -> tuple[Path | None, bool]:
        candidate = filename.strip().replace("\\", "/")
        while candidate.startswith("./"):
            candidate = candidate[2:]
        for prefix in (f"{root_name}/", f"{root.as_posix().rstrip('/')}/"):
            candidate = candidate.removeprefix(prefix)
        if candidate in by_relative:
            return by_relative[candidate], False
        matches = by_basename.get(Path(candidate).name, [])
        if len(matches) == 1:
            return matches[0], False
        if len(matches) > 1:
            return None, True
        return None, False

    label_by_path, missing_labelled, ambiguous_labelled = _read_label_rows(
        labels_path, resolve
    )
    if missing_labelled:
        raise ValueError(
            "labelled file(s) not found under samples directory: "
            + ", ".join(missing_labelled)
        )
    if ambiguous_labelled:
        raise ValueError(
            "labelled file name(s) are ambiguous; use a relative path: "
            + ", ".join(ambiguous_labelled)
        )

    private_path = (
        Path(private_labels_path)
        if private_labels_path is not None
        else labels_path.with_name("labels.private.csv")
    )
    private_found = 0
    if private_path.is_file():
        private_labels, _, _ = _read_label_rows(private_path, resolve)
        private_found = len(private_labels)
        for path, label in private_labels.items():
            label_by_path.setdefault(path, label)
    if not private_path.is_file() or private_found == 0:
        print("private samples not found, skipping")

    unlabelled = [
        path.relative_to(root).as_posix()
        for path in sample_files
        if not path.relative_to(root).as_posix().startswith("private/")
        and path not in label_by_path
    ]
    if unlabelled:
        raise ValueError(f"labels file is missing samples: {', '.join(unlabelled)}")
    return [
        (path, label_by_path[path])
        for path in sorted(
            label_by_path, key=lambda item: item.relative_to(root).as_posix()
        )
    ]


_MAX_OUTPUT_PATH_CHARS = 20
_URL_SCHEME_RE = re.compile(
    r"(?:https?|hxxps?)://[^\s<>\"'`)]+",
    re.IGNORECASE,
)
_BARE_URL_RE = re.compile(
    r"(?<![\w@./-])(?:[A-Za-z0-9-]+(?:\[\.\]|\.))+[A-Za-z]{2,}(?::\d+)?"
    r"(?:/[^\s<>\"'`)]*|[?#][^\s<>\"'`)]*)",
    re.IGNORECASE,
)


def truncate_url_for_output(url: str, *, max_path_chars: int = _MAX_OUTPUT_PATH_CHARS) -> str:
    """Reduce a URL to its defanged registered domain plus a short path, dropping query/fragment."""
    raw = url.strip()
    scheme_match = re.match(r"^(https?|hxxps?)://", raw, re.IGNORECASE)
    scheme = ""
    rest = raw
    if scheme_match:
        raw_scheme = scheme_match.group(1).lower()
        scheme = "hxxps://" if raw_scheme in {"https", "hxxps"} else "hxxp://"
        rest = raw[scheme_match.end() :]
    rest = re.split(r"[?#]", rest, maxsplit=1)[0]
    if "/" in rest:
        host_part, path_part = rest.split("/", 1)
        path = "/" + path_part
    else:
        host_part, path = rest, ""
    if "@" in host_part:
        host_part = host_part.rsplit("@", 1)[1]
    host_plain = host_part.replace("[.]", ".").strip(".").lower()
    host_no_port = host_plain.split(":", 1)[0] if host_plain.count(":") == 1 else host_plain
    try:
        ipaddress.ip_address(host_no_port)
        registrable = ""
    except ValueError:
        registrable = registered_domain(host_no_port)
    display_host = defang_domain(registrable or host_no_port or host_plain)
    display_path = ""
    segments = [segment for segment in path.split("/") if segment]
    if segments:
        display_path = "/" + segments[0][:max_path_chars]
    return f"{scheme}{display_host}{display_path}"


def _strip_trailing_punctuation(token: str) -> tuple[str, str]:
    trailing = ""
    while token and token[-1] in ".,;:!?)]'\"":
        trailing = token[-1] + trailing
        token = token[:-1]
    return token, trailing


def _replace_url_match(match: re.Match[str]) -> str:
    token, trailing = _strip_trailing_punctuation(match.group(0))
    if not token:
        return match.group(0)
    return truncate_url_for_output(token) + trailing


def sanitize_output_text(text: str) -> str:
    """Truncate URLs in rendered output and remove query strings/fragments."""
    text = _URL_SCHEME_RE.sub(_replace_url_match, text)
    return _BARE_URL_RE.sub(_replace_url_match, text)


def prediction_class(verdict: str) -> str:
    """Map triage verdict to binary evaluation class."""
    return "phishing" if verdict in {"MALICIOUS", "SUSPICIOUS"} else "legit"


def compute_metrics(pairs: list[tuple[str, str]]) -> dict[str, Any]:
    """Compute confusion matrix and metrics from (actual, predicted) pairs."""
    tp = fp = tn = fn = 0
    for actual, predicted in pairs:
        if actual == "phishing" and predicted == "phishing":
            tp += 1
        elif actual == "legit" and predicted == "phishing":
            fp += 1
        elif actual == "legit" and predicted == "legit":
            tn += 1
        else:
            fn += 1
    total = tp + fp + tn + fn
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "total": total,
        "accuracy": (tp + tn) / total if total else 0.0,
        "precision": tp / (tp + fp) if (tp + fp) else 0.0,
        "recall": tp / (tp + fn) if (tp + fn) else 0.0,
        "false_positive_rate": fp / (fp + tn) if (fp + tn) else 0.0,
    }


def _snapshot_report(report: dict[str, Any]) -> dict[str, Any]:
    """Store the verdict and evidence fields needed for metrics and explanations."""
    keys = (
        "input_file",
        "verdict",
        "confidence",
        "llm_used",
        "model",
        "heuristic_score",
        "heuristic_verdict",
        "guardrail_override",
        "guardrail_reason",
        "llm_escalated",
        "llm_note",
        "injection_detected",
        "rationale",
        "cited_evidence",
        "heuristic_findings",
        "enrichments",
    )
    return {key: report.get(key) for key in keys}


def _checkpoint_key(mode: str, model: str, offline: bool, filename: str) -> str:
    model_part = model if mode == MODE_LLM else "-"
    network_part = "offline" if offline else "live"
    return f"{mode}|{model_part}|{network_part}|{filename}"


def _confusion_matrix_lines(metrics: dict[str, Any]) -> list[str]:
    return [
        "                 predicted phishing   predicted legit",
        f"actual phishing  TP={metrics['tp']:<17} FN={metrics['fn']}",
        f"actual legit     FP={metrics['fp']:<17} TN={metrics['tn']}",
    ]


def _format_metric(value: float) -> str:
    return f"{value:.3f} ({value:.2%})"


def _misclassification_evidence(snapshot: dict[str, Any]) -> list[str]:
    evidence: list[str] = []
    evidence.append(
        f"verdict={snapshot.get('verdict')} confidence={snapshot.get('confidence')} "
        f"heuristic_score={snapshot.get('heuristic_score')} "
        f"({snapshot.get('heuristic_verdict')}) llm_used={snapshot.get('llm_used')}"
    )
    rationale = snapshot.get("rationale")
    if rationale:
        evidence.append(f"rationale: {rationale}")
    if snapshot.get("guardrail_override"):
        evidence.append(f"guardrail override: {snapshot.get('guardrail_reason')}")
    if snapshot.get("llm_escalated"):
        evidence.append("llm_escalated=True (LLM raised the deterministic verdict with cited strong evidence)")
    if snapshot.get("llm_note"):
        evidence.append(f"llm_note (not applied): {snapshot.get('llm_note')}")
    if snapshot.get("injection_detected"):
        evidence.append("prompt injection detected in email")

    for finding in snapshot.get("heuristic_findings") or []:
        details = "; ".join(finding.get("evidence") or [])[:300]
        line = (
            f"finding {finding.get('id')} {finding.get('name')} "
            f"[{finding.get('severity')}, +{finding.get('points')}]: "
            f"{finding.get('description')}"
        )
        if details:
            line += f" (evidence: {details})"
        evidence.append(line)

    enrichments = snapshot.get("enrichments") or []
    if enrichments:
        relevant = [
            item
            for item in enrichments
            if item.get("malicious") or item.get("status") in {"ok", "error"}
        ]
        for item in relevant[:10]:
            evidence.append(
                f"enrichment {item.get('id')} {item.get('provider')} "
                f"{item.get('indicator_type')} {item.get('indicator')}: "
                f"{item.get('status')} malicious={item.get('malicious')} - {item.get('summary')}"
            )
        if not relevant:
            evidence.append("enrichments: no ok/error/malicious results (skipped or not found)")
    else:
        evidence.append("enrichments: none run in this mode")

    cited = snapshot.get("cited_evidence") or []
    if cited:
        evidence.append(
            "cited evidence: "
            + "; ".join(f"[{item.get('id')}] {item.get('text')}" for item in cited[:10])
        )
    return [sanitize_output_text(line) for line in evidence]


def _build_mode_summary(
    mode: str,
    title: str,
    model_name: str,
    offline: bool,
    evaluations: list[dict[str, Any]],
) -> dict[str, Any]:
    pairs = [
        (item["actual"], prediction_class(str(item["snapshot"].get("verdict", ""))))
        for item in evaluations
    ]
    metrics = compute_metrics(pairs)
    misclassified = [
        item
        for item in evaluations
        if prediction_class(str(item["snapshot"].get("verdict", ""))) != item["actual"]
    ]
    return {
        "mode": mode,
        "title": title,
        "model": model_name if mode == MODE_LLM else "-",
        "offline": offline,
        "evaluations": evaluations,
        "metrics": metrics,
        "misclassified": misclassified,
    }


def run_evaluation(
    *,
    examples: list[tuple[Path, str]],
    settings: Settings,
    model_name: str,
    offline: bool,
    checkpoint: Checkpoint,
    store: Store,
    audit: AuditLogger,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    samples_dir: Path | None = None,
) -> dict[str, Any]:
    """Run all three evaluation modes, checkpointing each completed file.

    Returns a summary dict including per-mode metrics and any quota stop reason.
    """
    offline_vt = OfflineProvider("virustotal")
    offline_urlhaus = OfflineProvider("urlhaus")
    limiter = EvalRateLimiter(checkpoint, clock=clock, sleep=sleep)

    vt_client: Any = None
    urlhaus_client: Any = None
    if not offline:
        if settings.vt_api_key:
            vt_client = RateLimitedVtClient(
                VirusTotalClient(
                    settings.vt_api_key,
                    audit=audit,
                    timeout=settings.request_timeout,
                    max_retries=settings.max_retries,
                    backoff=settings.backoff_seconds,
                ),
                limiter,
            )
        if settings.urlhaus_auth_key:
            urlhaus_client = UrlhausClient(
                settings.urlhaus_auth_key,
                audit=audit,
                timeout=settings.request_timeout,
                max_retries=settings.max_retries,
                backoff=settings.backoff_seconds,
            )

    mode_specs = [
        (MODE_HEURISTICS, False, False),
        (MODE_ENRICHMENT, True, False),
        (MODE_LLM, True, not offline),
    ]
    mode_summaries: list[dict[str, Any]] = []
    stopped_reason: str | None = None
    stopped_mode: str | None = None

    for mode, do_enrich, do_llm in mode_specs:
        evaluations: list[dict[str, Any]] = []
        if stopped_reason is not None:
            break
        for path, actual in examples:
            display_name = path.name
            if samples_dir is not None:
                try:
                    display_name = path.relative_to(samples_dir).as_posix()
                except ValueError:
                    pass
            key = _checkpoint_key(mode, model_name, offline, display_name)
            snapshot = checkpoint.get(key)
            if snapshot is None:
                try:
                    report, _ = triage_file(
                        path,
                        settings,
                        do_enrich=do_enrich,
                        do_llm=do_llm,
                        audit=audit,
                        store=store,
                        vt_client=(offline_vt if offline else vt_client),
                        urlhaus_client=(offline_urlhaus if offline else urlhaus_client),
                        save_report=False,
                    )
                except QuotaExceeded as exc:
                    stopped_reason = str(exc)
                    stopped_mode = mode
                    break
                snapshot = _snapshot_report(report)
                checkpoint.put(key, snapshot)
            evaluations.append(
                {"filename": display_name, "actual": actual, "snapshot": snapshot}
            )
        mode_summaries.append(
            _build_mode_summary(
                mode,
                MODE_TITLES[mode] + (" (offline)" if offline else ""),
                model_name,
                offline,
                evaluations,
            )
        )

    return {
        "model": model_name,
        "offline": offline,
        "modes": mode_summaries,
        "stopped_reason": stopped_reason,
        "stopped_mode": stopped_mode,
        "total_examples": len(examples),
    }


def _render_mode_markdown(mode_summary: dict[str, Any]) -> list[str]:
    metrics = mode_summary["metrics"]
    lines: list[str] = []
    lines.append(f"## {mode_summary['title']}")
    lines.append("")
    if mode_summary["mode"] == MODE_LLM:
        lines.append(f"- Model: `{mode_summary['model']}`")
        if mode_summary["offline"]:
            lines.append("- Offline mode: LLM network call skipped (heuristic fallback)")
    lines.append(
        f"- Evaluated: {metrics['total']} / {mode_summary.get('expected_total', metrics['total'])} "
        f"(TP={metrics['tp']}, FP={metrics['fp']}, TN={metrics['tn']}, FN={metrics['fn']})"
    )
    lines.append("")
    lines.append("Confusion matrix (rows=actual, columns=predicted):")
    lines.append("```")
    lines.extend(_confusion_matrix_lines(metrics))
    lines.append("```")
    lines.append("")
    lines.append(f"- Accuracy: {_format_metric(metrics['accuracy'])}")
    lines.append(f"- Precision: {_format_metric(metrics['precision'])}")
    lines.append(f"- Recall: {_format_metric(metrics['recall'])}")
    lines.append(
        f"- False positive rate: {_format_metric(metrics['false_positive_rate'])}"
    )
    lines.append("")

    if mode_summary["evaluations"]:
        lines.append(
            "| File | Actual | Predicted | Verdict | Confidence | Heuristic score | "
            "LLM used | Guardrail | LLM escalated |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for item in mode_summary["evaluations"]:
            snapshot = item["snapshot"]
            verdict = str(snapshot.get("verdict", ""))
            confidence = snapshot.get("confidence")
            confidence_text = f"{float(confidence):.2f}" if isinstance(confidence, (int, float)) else str(confidence)
            lines.append(
                f"| {item['filename']} | {item['actual']} | {prediction_class(verdict)} | "
                f"{verdict} | {confidence_text} | {snapshot.get('heuristic_score')} | "
                f"{snapshot.get('llm_used')} | {snapshot.get('guardrail_override')} | "
                f"{snapshot.get('llm_escalated', False)} |"
            )
        lines.append("")

    misclassified = mode_summary["misclassified"]
    if not misclassified:
        lines.append("### Misclassified emails")
        lines.append("")
        lines.append("None.")
        lines.append("")
    else:
        lines.append("### Misclassified emails")
        lines.append("")
        for item in misclassified:
            snapshot = item["snapshot"]
            verdict = str(snapshot.get("verdict", ""))
            predicted = prediction_class(verdict)
            lines.append(
                f"#### {item['filename']} (actual={item['actual']}, predicted={predicted}, "
                f"verdict={verdict})"
            )
            lines.append("")
            for evidence_line in _misclassification_evidence(snapshot):
                lines.append(f"- {evidence_line}")
            lines.append("")
    return lines


def render_markdown(
    summary: dict[str, Any],
    *,
    labels_path: Path,
    samples_dir: Path,
    db_path: Path,
    checkpoint_path: Path,
    folder_counts: dict[str, int] | None = None,
) -> str:
    """Render evaluation summary as markdown with URLs truncated and defanged."""
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines: list[str] = []
    lines.append("# Phishing Triage Evaluation Results")
    lines.append("")
    lines.append(f"- Generated: {generated}")
    lines.append(f"- Labels: `{labels_path}`")
    lines.append(f"- Samples directory: `{samples_dir}`")
    if folder_counts is not None:
        counts_text = "; ".join(
            f"{Path(samples_dir).name}/{folder}/: {count}"
            if folder != "."
            else f"{Path(samples_dir).name}/: {count}"
            for folder, count in sorted(folder_counts.items())
        )
        lines.append(f"- Files found per folder: {counts_text}")
    lines.append(f"- Full pipeline model: `{summary['model']}`")
    lines.append(f"- Offline mode: {summary['offline']}")
    lines.append(f"- Enrichment cache DB: `{db_path}`")
    lines.append(f"- Resume checkpoint: `{checkpoint_path}`")
    lines.append(
        f"- VirusTotal free-tier limits enforced: {VT_FREE_TIER_PER_MINUTE} requests/min, "
        f"{VT_FREE_TIER_PER_DAY} requests/day"
    )
    lines.append("")
    if summary.get("stopped_reason"):
        lines.append(
            f"> **Evaluation paused ({summary.get('stopped_mode')}):** "
            f"{summary['stopped_reason']}. Completed results were checkpointed; "
            "re-run the same command to resume."
        )
        lines.append("")

    lines.append("## Mode comparison")
    lines.append("")
    lines.append(
        "| Mode | Model | Evaluated | TP | FP | TN | FN | Accuracy | Precision | Recall | False positive rate |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for mode_summary in summary["modes"]:
        metrics = mode_summary["metrics"]
        lines.append(
            f"| {mode_summary['title']} | {mode_summary['model']} | {metrics['total']} | "
            f"{metrics['tp']} | {metrics['fp']} | {metrics['tn']} | {metrics['fn']} | "
            f"{_format_metric(metrics['accuracy'])} | {_format_metric(metrics['precision'])} | "
            f"{_format_metric(metrics['recall'])} | "
            f"{_format_metric(metrics['false_positive_rate'])} |"
        )
    lines.append("")

    for mode_summary in summary["modes"]:
        lines.extend(_render_mode_markdown(mode_summary))

    lines.append("## Notes")
    lines.append("")
    lines.append("- MALICIOUS and SUSPICIOUS verdicts are treated as 'phishing'; LIKELY_SAFE as 'legit'.")
    lines.append("- Enrichment lookups are cached in the SQLite database and reused on subsequent runs.")
    lines.append("- Completed per-file results are checkpointed; rerun the same command after a quota stop.")
    if summary["offline"]:
        lines.append("- Offline mode skips network calls: cache-only enrichment and LLM fallback.")
    lines.append("- Output URLs are truncated to the defanged registered domain plus a short path; query strings and fragments are omitted.")
    lines.append("")
    return sanitize_output_text("\n".join(lines))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate phishing triage on labeled samples across three pipeline modes."
    )
    parser.add_argument("--labels", type=Path, default=DEFAULT_LABELS, help="Labels CSV path")
    parser.add_argument(
        "--samples-dir", type=Path, default=DEFAULT_SAMPLES_DIR, help="Directory containing .eml files"
    )
    parser.add_argument(
        "--private-labels",
        type=Path,
        default=None,
        help="Optional private labels CSV path (default: labels.private.csv next to --labels)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Markdown results path (default: eval/results_<UTC date>.md)",
    )
    parser.add_argument(
        "--model",
        help=(
            "Gemini model for full pipeline (e.g. gemini-3.5-flash, gemini-3.5-flash-lite; "
            "aliases: flash, flash-lite)"
        ),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip all network calls (cache-only enrichment and heuristic fallback instead of LLM)",
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite cache database path")
    parser.add_argument(
        "--checkpoint", type=Path, default=DEFAULT_CHECKPOINT, help="Resume checkpoint JSON path"
    )
    parser.add_argument(
        "--audit-log", type=Path, default=DEFAULT_AUDIT_LOG, help="Audit log JSONL path"
    )
    parser.add_argument(
        "--fresh", action="store_true", help="Ignore previously completed checkpoint results"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        _, folder_counts = discover_samples(args.samples_dir)
        print("\n".join(folder_count_lines(args.samples_dir, folder_counts)))
        examples = load_labels(args.labels, args.samples_dir, args.private_labels)
    except (OSError, ValueError) as exc:
        print(f"Error loading labels: {exc}", file=sys.stderr)
        return 1

    base_settings = load_settings()
    model_name = (
        MODEL_ALIASES.get(args.model.strip().lower(), args.model.strip())
        if args.model
        else base_settings.gemini_model
    )
    settings = Settings(
        vt_api_key=base_settings.vt_api_key,
        urlhaus_auth_key=base_settings.urlhaus_auth_key,
        gemini_api_key=base_settings.gemini_api_key,
        gemini_model=model_name,
        request_timeout=base_settings.request_timeout,
        max_retries=base_settings.max_retries,
        backoff_seconds=base_settings.backoff_seconds,
        cache_ttl_seconds=base_settings.cache_ttl_seconds,
        db_path=args.db,
        audit_log_path=args.audit_log,
        reports_dir=base_settings.reports_dir,
        max_indicators_per_type=base_settings.max_indicators_per_type,
    )

    checkpoint = Checkpoint(args.checkpoint)
    if args.fresh:
        checkpoint.clear_completed()
    store = Store(settings.db_path, ttl_seconds=settings.cache_ttl_seconds)
    audit = AuditLogger(settings.audit_log_path, redact_values=settings.secrets())

    summary = run_evaluation(
        examples=examples,
        settings=settings,
        model_name=model_name,
        offline=args.offline,
        checkpoint=checkpoint,
        store=store,
        audit=audit,
        samples_dir=args.samples_dir,
    )
    for mode_summary in summary["modes"]:
        # Expected total is known even if a quota stop cut a mode short.
        mode_summary["expected_total"] = len(examples)

    output_path = args.output or (EVAL_DIR / f"results_{datetime.now(UTC):%Y-%m-%d}.md")
    markdown = render_markdown(
        summary,
        labels_path=args.labels,
        samples_dir=args.samples_dir,
        db_path=settings.db_path,
        checkpoint_path=args.checkpoint,
        folder_counts=folder_counts,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(markdown, encoding="utf-8")
    print(markdown)
    print(f"Results saved to {output_path}")
    if summary.get("stopped_reason"):
        print(
            f"Paused: {summary['stopped_reason']}. Progress is saved; re-run to resume.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
