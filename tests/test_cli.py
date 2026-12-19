import json
from pathlib import Path

import pytest

from phishing_triage.cli import main


@pytest.fixture(autouse=True)
def _blank_keys(monkeypatch):
    for name in (
        "VT_API_KEY",
        "URLHAUS_AUTH_KEY",
        "GEMINI_API_KEY",
        "GEMINI_MODEL",
        "PHISHING_TRIAGE_DATA_DIR",
        "PHISHING_TRIAGE_OUTPUT_DIR",
    ):
        monkeypatch.setenv(name, "")


def _args(tmp_path: Path, email: Path | None = None, *extra: str) -> list[str]:
    args = [
        "--output-dir", str(tmp_path / "reports"),
        "--db", str(tmp_path / "cases.sqlite"),
        "--audit-log", str(tmp_path / "audit.jsonl"),
        *extra,
    ]
    if email is not None:
        args.insert(0, str(email))
    return args


def test_cli_summary_output_defanged(phishing_eml: Path, tmp_path: Path, capsys):
    code = main(_args(tmp_path, phishing_eml, "--no-enrich", "--no-llm"))
    out = capsys.readouterr().out
    assert code == 0
    assert "MALICIOUS" in out
    assert "hxxp://paypal-verify[.]tk/login" in out
    assert "http://paypal-verify.tk" not in out
    assert "http://203.0.113.10" not in out
    assert (tmp_path / "audit.jsonl").exists()
    assert list((tmp_path / "reports").glob("report_*.json"))


def test_cli_json_output_is_valid_and_defanged(phishing_eml: Path, tmp_path: Path, capsys):
    code = main(_args(tmp_path, phishing_eml, "--no-enrich", "--no-llm", "--json"))
    out = capsys.readouterr().out
    assert code == 0
    report = json.loads(out)
    assert report["verdict"] == "MALICIOUS"
    assert report["case_id"] == 1
    assert "http://paypal-verify.tk" not in out


def test_cli_runs_without_flags_when_keys_missing(phishing_eml: Path, tmp_path: Path, capsys):
    code = main(_args(tmp_path, phishing_eml, "--json"))
    out = capsys.readouterr().out
    assert code == 0
    report = json.loads(out)
    assert all(e["status"] == "skipped" for e in report["enrichments"])
    assert report["llm_used"] is False


def test_cli_missing_file_returns_error(tmp_path: Path, capsys):
    code = main(_args(tmp_path, tmp_path / "nope.eml"))
    assert code == 1
    assert "not found" in capsys.readouterr().err


def test_cli_no_args_errors(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main([])
    assert exc_info.value.code == 2


def test_cli_history_and_show_case(phishing_eml: Path, tmp_path: Path, capsys):
    main(_args(tmp_path, phishing_eml, "--no-enrich", "--no-llm"))
    capsys.readouterr()

    code = main(_args(tmp_path, None, "--history"))
    out = capsys.readouterr().out
    assert code == 0
    assert "MALICIOUS" in out
    assert "phishing.eml" in out

    code = main(_args(tmp_path, None, "--show-case", "1"))
    out = capsys.readouterr().out
    assert code == 0
    stored = json.loads(out)
    assert stored["case_id"] == 1
    assert stored["verdict"] == "MALICIOUS"

    code = main(_args(tmp_path, None, "--show-case", "99"))
    assert code == 1
    assert "not found" in capsys.readouterr().err


def test_cli_history_empty(tmp_path: Path, capsys):
    code = main(_args(tmp_path, None, "--history"))
    assert code == 0
    assert "No cases recorded" in capsys.readouterr().out


def test_cli_output_dir_holds_cache_reports_and_audit(phishing_eml: Path, tmp_path: Path, capsys):
    data_dir = tmp_path / "chosen-data"
    code = main(
        [
            str(phishing_eml),
            "--output-dir", str(data_dir),
            "--no-enrich",
            "--no-llm",
        ]
    )
    capsys.readouterr()
    assert code == 0
    assert (data_dir / "phishing_triage.sqlite").is_file()
    assert (data_dir / "audit.jsonl").is_file()
    assert list(data_dir.glob("report_*.json"))


def test_cli_data_dir_env_override(phishing_eml: Path, tmp_path: Path, monkeypatch, capsys):
    data_dir = tmp_path / "env-data"
    monkeypatch.setenv("PHISHING_TRIAGE_DATA_DIR", str(data_dir))
    code = main([str(phishing_eml), "--no-enrich", "--no-llm"])
    capsys.readouterr()
    assert code == 0
    assert (data_dir / "phishing_triage.sqlite").is_file()
    assert (data_dir / "audit.jsonl").is_file()
    assert list(data_dir.glob("report_*.json"))
