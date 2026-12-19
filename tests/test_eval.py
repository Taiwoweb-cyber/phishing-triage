import csv
import subprocess
from pathlib import Path

import pytest

import eval.run_eval as eval_run
from phishing_triage.audit import AuditLogger
from phishing_triage.cache import Store
from phishing_triage.config import Settings


def test_compute_metrics_all_cells():
    metrics = eval_run.compute_metrics(
        [
            ("phishing", "phishing"),
            ("phishing", "phishing"),
            ("phishing", "legit"),
            ("legit", "phishing"),
            ("legit", "legit"),
            ("legit", "legit"),
        ]
    )
    assert metrics["tp"] == 2
    assert metrics["fn"] == 1
    assert metrics["fp"] == 1
    assert metrics["tn"] == 2
    assert metrics["accuracy"] == pytest.approx(4 / 6)
    assert metrics["precision"] == pytest.approx(2 / 3)
    assert metrics["recall"] == pytest.approx(2 / 3)
    assert metrics["false_positive_rate"] == pytest.approx(1 / 3)


def test_load_labels_requires_every_sample(tmp_path):
    samples = tmp_path / "samples"
    samples.mkdir()
    (samples / "a.eml").write_text("Subject: x\n\nbody", encoding="utf-8")
    (samples / "b.eml").write_text("Subject: y\n\nbody", encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("filename,label\na.eml,phishing\n", encoding="utf-8")
    with pytest.raises(ValueError, match="b.eml"):
        eval_run.load_labels(labels, samples)

    labels.write_text("filename,label\na.eml,phishing\nb.eml,legit\n", encoding="utf-8")
    loaded = eval_run.load_labels(labels, samples)
    assert [(path.name, label) for path, label in loaded] == [
        ("a.eml", "phishing"),
        ("b.eml", "legit"),
    ]


def test_load_labels_recurses_and_reports_missing_labelled(tmp_path):
    samples = tmp_path / "samples"
    private = samples / "private"
    private.mkdir(parents=True)
    (samples / "a.eml").write_text("Subject: x\n\nbody", encoding="utf-8")
    (private / "b.eml").write_text("Subject: y\n\nbody", encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("filename,label\na.eml,phishing\n", encoding="utf-8")
    private_labels = tmp_path / "labels.private.csv"
    private_labels.write_text(
        "filename,label\nprivate/b.eml,legit\n", encoding="utf-8"
    )
    loaded = eval_run.load_labels(labels, samples)
    assert [(path.relative_to(samples).as_posix(), label) for path, label in loaded] == [
        ("a.eml", "phishing"),
        ("private/b.eml", "legit"),
    ]

    files, counts = eval_run.discover_samples(samples)
    assert [path.name for path in files] == ["a.eml", "b.eml"]
    assert counts == {".": 1, "private": 1}
    lines = eval_run.folder_count_lines(samples, counts)
    assert any("samples/: 1" in line for line in lines)
    assert any("samples/private/: 1" in line for line in lines)

    labels.write_text(
        "filename,label\na.eml,phishing\nprivate/ghost.eml,phishing\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="ghost.eml"):
        eval_run.load_labels(labels, samples)


def test_load_labels_merges_private_and_skips_when_absent(tmp_path, capsys):
    samples = tmp_path / "samples"
    private = samples / "private"
    private.mkdir(parents=True)
    (samples / "a.eml").write_text("Subject: x\n\nbody", encoding="utf-8")
    (private / "b.eml").write_text("Subject: y\n\nbody", encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text("filename,label\na.eml,phishing\n", encoding="utf-8")
    private_labels = tmp_path / "labels.private.csv"
    private_labels.write_text(
        "filename,label\nprivate/b.eml,legit\n", encoding="utf-8"
    )

    loaded = eval_run.load_labels(labels, samples)
    assert [(path.relative_to(samples).as_posix(), label) for path, label in loaded] == [
        ("a.eml", "phishing"),
        ("private/b.eml", "legit"),
    ]
    assert "private samples not found, skipping" not in capsys.readouterr().out

    private_labels.unlink()
    loaded = eval_run.load_labels(labels, samples)
    assert [(path.relative_to(samples).as_posix(), label) for path, label in loaded] == [
        ("a.eml", "phishing"),
    ]
    assert "private samples not found, skipping" in capsys.readouterr().out

    private_labels.write_text(
        "filename,label\nprivate/ghost.eml,legit\n", encoding="utf-8"
    )
    loaded = eval_run.load_labels(labels, samples)
    assert [(path.relative_to(samples).as_posix(), label) for path, label in loaded] == [
        ("a.eml", "phishing"),
    ]
    assert "private samples not found, skipping" in capsys.readouterr().out


def test_load_labels_keeps_missing_public_error_with_private_labels_present(tmp_path):
    samples = tmp_path / "samples"
    private = samples / "private"
    private.mkdir(parents=True)
    (samples / "a.eml").write_text("Subject: x\n\nbody", encoding="utf-8")
    (private / "b.eml").write_text("Subject: y\n\nbody", encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "filename,label\na.eml,phishing\nmissing.eml,phishing\n", encoding="utf-8"
    )
    private_labels = tmp_path / "labels.private.csv"
    private_labels.write_text(
        "filename,label\nprivate/b.eml,legit\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="missing.eml"):
        eval_run.load_labels(labels, samples)


def test_public_labels_match_git_tracked_samples():
    root = Path(__file__).resolve().parents[1]
    tracked_output = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--", "samples"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    tracked = {
        line.strip()
        for line in tracked_output.splitlines()
        if line.strip().lower().endswith(".eml")
    }
    labels_path = root / "eval" / "labels.csv"
    with labels_path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    labelled: set[str] = set()
    for row in rows:
        filename = (row.get("filename") or "").strip().replace("\\", "/")
        if not filename:
            continue
        while filename.startswith("./"):
            filename = filename[2:]
        labelled.add(f"samples/{filename.removeprefix('samples/')}")
    missing_labels = sorted(tracked - labelled)
    untracked_labels = sorted(labelled - tracked)
    assert not missing_labels, f"tracked sample(s) missing labels: {missing_labels}"
    assert not untracked_labels, f"labels.csv mentions untracked file(s): {untracked_labels}"
    private_tracked = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--", "eval/labels.private.csv"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert private_tracked == ""


def test_output_urls_truncated_and_query_strings_removed():
    assert (
        eval_run.truncate_url_for_output(
            "https://user:pass@paypa1-support.com:8443/login/verify?token=secret#frag"
        )
        == "hxxps://paypa1-support[.]com/login"
    )
    assert (
        eval_run.truncate_url_for_output("http://evil.co.uk/abcdefghijklmnopqrstuvwxyz?x=1")
        == "hxxp://evil[.]co[.]uk/abcdefghijklmnopqrst"
    )
    assert (
        eval_run.truncate_url_for_output("https://203[.]0[.]113[.]10/a/b?q=1")
        == "hxxps://203[.]0[.]113[.]10/a"
    )

    sanitized = eval_run.sanitize_output_text(
        "see https://sub.evil-example.com/account/verify?token=abc#frag, "
        "hxxps://evil[.]example[.]com/reset?x=1 and example[.]org/path?y=2."
    )
    assert "token=abc" not in sanitized
    assert "x=1" not in sanitized
    assert "y=2" not in sanitized
    assert "frag" not in sanitized
    assert "hxxps://evil-example[.]com/account" in sanitized
    assert "hxxps://example[.]com/reset" in sanitized
    assert "example[.]org/path." in sanitized


def test_main_reports_missing_labelled_file_and_folder_counts(tmp_path, capsys):
    samples = tmp_path / "samples"
    (samples / "private").mkdir(parents=True)
    (samples / "a.eml").write_text("Subject: x\n\nbody", encoding="utf-8")
    (samples / "private" / "b.eml").write_text("Subject: y\n\nbody", encoding="utf-8")
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "filename,label\na.eml,phishing\nprivate/b.eml,legit\nprivate/ghost.eml,phishing\n",
        encoding="utf-8",
    )
    code = eval_run.main(
        [
            "--labels", str(labels),
            "--samples-dir", str(samples),
            "--offline",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "samples/: 1" in captured.out
    assert "samples/private/: 1" in captured.out
    assert "ghost.eml" in captured.err
    assert "not found" in captured.err


def test_rate_limiter_persists_day_count_and_enforces_limits(tmp_path):
    now = [1000.0]
    sleeps: list[float] = []

    def fake_clock():
        return now[0]

    def fake_sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    checkpoint = eval_run.Checkpoint(tmp_path / "checkpoint.json")
    limiter = eval_run.EvalRateLimiter(
        checkpoint, per_minute=4, per_day=5, clock=fake_clock, sleep=fake_sleep
    )
    for _ in range(4):
        limiter.acquire()
    assert sleeps == []

    limiter.acquire()  # fifth request must wait for the minute window
    assert sleeps and sleeps[0] == pytest.approx(60.0)

    with pytest.raises(eval_run.QuotaExceeded):
        limiter.acquire()

    # A new limiter on the same day sees the persisted quota count and stops immediately.
    resumed = eval_run.EvalRateLimiter(
        eval_run.Checkpoint(tmp_path / "checkpoint.json"),
        per_minute=4,
        per_day=5,
        clock=fake_clock,
        sleep=fake_sleep,
    )
    with pytest.raises(eval_run.QuotaExceeded):
        resumed.acquire()


def test_eval_offline_skips_network_and_resumes_from_checkpoint(
    tmp_path, monkeypatch, capsys, phishing_eml, benign_eml
):
    samples = tmp_path / "samples"
    samples.mkdir()
    (samples / "phish.eml").write_bytes(phishing_eml.read_bytes())
    (samples / "benign.eml").write_bytes(benign_eml.read_bytes())
    labels = tmp_path / "labels.csv"
    labels.write_text(
        "filename,label\nphish.eml,phishing\nbenign.eml,legit\n",
        encoding="utf-8",
    )

    def explode(*args, **kwargs):
        raise AssertionError("network clients must not be constructed in offline mode")

    monkeypatch.setattr(eval_run, "VirusTotalClient", explode)
    monkeypatch.setattr(eval_run, "UrlhausClient", explode)
    monkeypatch.setattr(
        eval_run,
        "load_settings",
        lambda: Settings(
            vt_api_key="dummy-vt",
            urlhaus_auth_key="dummy-urlhaus",
            gemini_api_key="dummy-gemini",
            db_path=tmp_path / "unused.sqlite",
            audit_log_path=tmp_path / "unused-audit.jsonl",
            reports_dir=tmp_path / "unused-reports",
        ),
    )

    output = tmp_path / "results.md"
    db = tmp_path / "cache.sqlite"
    checkpoint = tmp_path / "checkpoint.json"
    audit = tmp_path / "audit.jsonl"
    argv = [
        "--offline",
        "--labels",
        str(labels),
        "--samples-dir",
        str(samples),
        "--output",
        str(output),
        "--db",
        str(db),
        "--checkpoint",
        str(checkpoint),
        "--audit-log",
        str(audit),
    ]

    code = eval_run.main(argv)
    captured = capsys.readouterr()
    assert code == 0
    assert "private samples not found, skipping" in captured.out
    text = output.read_text(encoding="utf-8")
    assert "Confusion matrix" in text
    assert "Accuracy:" in text
    assert "Precision:" in text
    assert "Recall:" in text
    assert "False positive rate:" in text
    assert "Heuristics only" in text
    assert "Heuristics + enrichment" in text
    assert "Full pipeline (LLM)" in text
    assert "phish.eml" in text
    assert "benign.eml" in text
    assert "Misclassified emails" in text
    assert checkpoint.is_file()

    # Second offline run must resume from the checkpoint without rerunning the pipeline.
    monkeypatch.setattr(
        eval_run,
        "triage_file",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("completed evaluations should be loaded from checkpoint")
        ),
    )
    assert eval_run.main(argv) == 0


def test_quota_stop_saves_progress_and_resumes(tmp_path, monkeypatch):
    examples = [(Path("a.eml"), "phishing"), (Path("b.eml"), "legit")]

    report = {
        "input_file": "a.eml",
        "verdict": "MALICIOUS",
        "confidence": 0.9,
        "llm_used": False,
        "model": None,
        "heuristic_score": 70,
        "heuristic_verdict": "MALICIOUS",
        "guardrail_override": False,
        "guardrail_reason": None,
        "injection_detected": False,
        "rationale": "Strong heuristic evidence.",
        "cited_evidence": [],
        "heuristic_findings": [
            {
                "id": "H1",
                "name": "dmarc_fail",
                "severity": "high",
                "points": 30,
                "description": "DMARC failed.",
                "evidence": ["dmarc=fail"],
            }
        ],
        "enrichments": [],
    }
    calls: list[str] = []
    fail = {"b": True}

    def fake_triage(path, settings, **kwargs):
        calls.append(path.name)
        if path.name == "b.eml" and fail["b"]:
            raise eval_run.QuotaExceeded("daily quota reached")
        return dict(report, input_file=path.name), None

    monkeypatch.setattr(eval_run, "triage_file", fake_triage)
    settings = Settings(
        db_path=tmp_path / "db.sqlite",
        audit_log_path=tmp_path / "audit.jsonl",
        reports_dir=tmp_path / "reports",
    )
    checkpoint = eval_run.Checkpoint(tmp_path / "checkpoint.json")
    summary = eval_run.run_evaluation(
        examples=examples,
        settings=settings,
        model_name="test-model",
        offline=True,
        checkpoint=checkpoint,
        store=Store(settings.db_path),
        audit=AuditLogger(settings.audit_log_path),
    )
    assert summary["stopped_reason"] == "daily quota reached"
    assert summary["stopped_mode"] == eval_run.MODE_HEURISTICS
    assert calls == ["a.eml", "b.eml"]
    # a.eml was checkpointed before b.eml stopped the run.
    assert checkpoint.get("heuristics_only|-|offline|a.eml") is not None

    calls.clear()
    fail["b"] = False
    summary = eval_run.run_evaluation(
        examples=examples,
        settings=settings,
        model_name="test-model",
        offline=True,
        checkpoint=eval_run.Checkpoint(tmp_path / "checkpoint.json"),
        store=Store(settings.db_path),
        audit=AuditLogger(settings.audit_log_path),
    )
    assert summary["stopped_reason"] is None
    assert summary["stopped_mode"] is None
    # a.eml is served from checkpoint in heuristics mode; b.eml is evaluated then the
    # remaining modes run both files.
    assert calls[:3] == ["b.eml", "a.eml", "b.eml"]


def test_misclassified_email_evidence_rendered(tmp_path):
    snapshot = {
        "input_file": "phish.eml",
        "verdict": "LIKELY_SAFE",
        "confidence": 0.9,
        "llm_used": True,
        "model": "test-model",
        "heuristic_score": 0,
        "heuristic_verdict": "LIKELY_SAFE",
        "guardrail_override": False,
        "guardrail_reason": None,
        "injection_detected": False,
        "rationale": "The LLM thought this was safe.",
        "cited_evidence": [],
        "heuristic_findings": [
            {
                "id": "H1",
                "name": "lookalike_domain",
                "severity": "high",
                "points": 35,
                "description": "Lookalike domain.",
                "evidence": ["paypa1-support.example.com imitates paypal"],
            }
        ],
        "enrichments": [],
    }
    mode_summary = eval_run._build_mode_summary(
        eval_run.MODE_LLM,
        "Full pipeline (LLM)",
        "test-model",
        False,
        [{"filename": "phish.eml", "actual": "phishing", "snapshot": snapshot}],
    )
    markdown = eval_run.render_markdown(
        {"model": "test-model", "offline": False, "modes": [mode_summary], "stopped_reason": None},
        labels_path=tmp_path / "labels.csv",
        samples_dir=tmp_path / "samples",
        db_path=tmp_path / "cache.sqlite",
        checkpoint_path=tmp_path / "checkpoint.json",
    )
    assert "Misclassified emails" in markdown
    assert "phish.eml" in markdown
    assert "The LLM thought this was safe." in markdown
    assert "lookalike_domain" in markdown
    assert "paypa1-support.example.com imitates paypal" in markdown
    assert "FN=1" in markdown
