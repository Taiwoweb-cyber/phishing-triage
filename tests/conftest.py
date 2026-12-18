import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishing_triage.config import Settings


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def phishing_eml(fixtures_dir: Path) -> Path:
    return fixtures_dir / "phishing.eml"


@pytest.fixture
def benign_eml(fixtures_dir: Path) -> Path:
    return fixtures_dir / "benign.eml"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        db_path=tmp_path / "test.sqlite",
        audit_log_path=tmp_path / "audit.jsonl",
        reports_dir=tmp_path / "reports",
        max_retries=0,
        backoff_seconds=0.0,
    )
