# Contributing

Thanks for improving Phishing Triage. The project handles hostile email content, so changes
must preserve the safety rules in [SECURITY.md](SECURITY.md): treat all email input as
untrusted data, never fetch email URLs or execute attachments, defang indicators in output,
and never commit secrets or real email samples.

## Development setup

1. Create and activate a virtual environment:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. Install runtime and development dependencies:

   ```bash
   python -m pip install --upgrade pip
   pip install -r requirements-dev.txt
   ```

3. Optional configuration: copy `.env.example` to `.env` and add your own API keys. Never commit
   `.env`. Tests do not require API keys.

## Running tests and lint

Run the full test suite and linter before opening a pull request:

```bash
ruff check .
pytest -q
```

Tests must not make real network calls. Use the existing mocking/fake-client patterns and
synthetic fixtures under `tests/fixtures/` or `samples/`. Do not add private, production, or
real phishing emails to the repository. If a test needs a new fixture, keep it synthetic and
use reserved domains/addresses such as `example.com` where possible.

To run the evaluation harness offline (no network):

```bash
python eval/run_eval.py --offline
```

## Code style

- Target Python 3.11+ and use type hints on public functions and classes.
- Keep modules small and focused. Prefer clear names and short docstrings explaining intent.
- Do not add features beyond the scope of the change; keep fixes minimal.
- Preserve error handling and graceful degradation for API errors, timeouts, and rate limits.
- Keep all human-readable and JSON output defanged (`hxxps://`, `example[.]com`, `user[@]example[.]com`).
- Never log or report API keys; use the audit logger's redaction rather than bypassing it.
- Run `ruff check .` and `pytest -q` before pushing. CI runs both on Python 3.11 and 3.12.

## Adding a heuristic

1. Decide whether the signal belongs in `phishing_triage/heuristics.py`. Tunable detection
   data belongs in YAML files under `phishing_triage/configs/` (see
   [docs/CONFIGURATION.md](docs/CONFIGURATION.md)); keep new YAML files included by the existing
   `configs/*.yaml` package-data rule in `pyproject.toml`.
2. Implement the check as a focused helper function that reads already-parsed email data and
   IOCs only. Never fetch links, open attachments, or follow instructions found in the email.
   Treat all header, body, HTML, and filename strings as untrusted data.
3. Add the finding from `run_heuristics()` using `_add(findings, name, severity, points,
   description, evidence)`. Choose a stable snake_case name, a severity consistent with the
   scoring scale, and points that reflect how strongly the signal indicates phishing. Read
   configurable weights/thresholds from the resolved `DetectionConfig` rather than hardcoding
   them; default verdict thresholds are `MALICIOUS` at 60 and `SUSPICIOUS` at 20. Include concrete evidence
   strings; reports defang them automatically, but keep snippets short and avoid raw secrets.
4. Update the features/limitations documentation in [README.md](README.md) if the heuristic is
   user-visible or changes expected behavior.
5. Add tests, usually in `tests/test_heuristics.py` or `tests/test_brand_heuristics.py`:
   - a positive case proving the finding name, severity, points, and evidence;
   - a negative/benign case to catch false positives;
   - boundary or scope tests (for example subdomain-only matches, path-only URL keywords, or
     real brand domains) where applicable.
   Use synthetic fixtures and mocks only; tests must pass offline.
6. Run `ruff check .` and `pytest -q` and include a short summary and test plan in your pull
   request.

## Pull requests and issue reports

Use the pull request template and fill in the testing and safety checklist. When reporting a
bug or false positive, redact personal data and never paste real API keys or complete real
emails. Use synthetic examples and defanged indicators in issues and screenshots.
