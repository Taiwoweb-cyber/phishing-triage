"""Append-only JSONL audit log for every external tool call."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .defang import defang_text


class AuditLogger:
    """Records tool name, defanged query, result summary, and UTC timestamp."""

    def __init__(self, path: str | Path, redact_values: Iterable[str] = ()) -> None:
        self.path = Path(path)
        self._secrets = [s for s in redact_values if s and len(s) >= 4]
        self._lock = threading.Lock()

    def redact(self, text: str) -> str:
        """Replace any configured secret values with '***'."""
        for secret in self._secrets:
            text = text.replace(secret, "***")
        return text

    def log(self, tool: str, query: str, result_summary: str) -> None:
        """Append one audit record; secrets are redacted and IOCs defanged."""
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "query": defang_text(self.redact(str(query))),
            "result_summary": defang_text(self.redact(str(result_summary))),
        }
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
