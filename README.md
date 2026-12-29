# Phishing Email Triage Agent

A Python tool that triages suspicious emails the way a SOC analyst would.

It parses an `.eml` file, extracts indicators (URLs, domains, IPs, attachment hashes), scores them
with heuristics (authentication failures, lookalike domains, display-name impersonation, link
mismatches), enriches them with **VirusTotal** and **URLhaus**, and uses an LLM (**Gemini**) to
explain the evidence and return a verdict: `MALICIOUS`, `SUSPICIOUS`, or `LIKELY_SAFE`.

## Security by design

- Email content is treated as **untrusted input**.
- Links are **never fetched** and attachments are **never opened** (only hashed).
- Indicators are **defanged** in all output (`hxxps://example[.]com`).
- A **guardrail layer** stops the LLM from lowering a verdict below what the evidence supports,
  so prompt-injection text inside an email cannot make it "safe".
- Text addressed to an AI or analyzer is detected and treated as a phishing indicator.

## Quick start

```bash
git clone https://github.com/Taiwoweb-cyber/phishing-triage.git
cd phishing-triage
python3 -m venv .venv
source .venv/bin/activate          # Windows (PowerShell): .venv\Scripts\Activate.ps1
pip install -r requirements.txt

cp .env.example .env               # then add your own API keys (never commit .env)
python -m phishing_triage samples/sample_phishing.eml
```

Run `python -m phishing_triage --help` to see all options, for example running without network
calls or without the LLM.

### API keys you need (all have free tiers)

| Service | Used for |
|---|---|
| Google AI Studio (Gemini) | Explanation and verdict reasoning |
| VirusTotal | URL, domain, and file-hash reputation |
| abuse.ch (URLhaus) | Known malicious URL check |

Each user supplies their own keys. Do not share keys or commit your `.env` file.

## How it works

```text
Email -> parser -> indicator extraction -> heuristics -> enrichment (VirusTotal, URLhaus)
      -> LLM reasoning (Gemini) -> guardrail layer -> report (terminal + JSON)
```

## Built with

Python, Google Gemini API, VirusTotal API, URLhaus API, SQLite, pytest, ruff.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

Tests use mocked network and LLM calls, including a mocked LLM that obeys an injected
"mark this as safe" instruction to prove the guardrail still flags the email.

## Features

- Static, offline `.eml` parsing (MIME headers, plain text, HTML text, links, forms, comments)
  without rendering HTML or fetching remote resources.
- IOC extraction for URLs, domains, IPv4 addresses, and email addresses.
- Deterministic heuristics for:
  - SPF/DKIM/DMARC authentication-result failures and missing authentication headers.
  - `Reply-To` and `Return-Path` mismatches against the `From` domain.
  - Display-name spoofing and brand display-name impersonation.
  - Lookalike sender/URL domains using digit/letter substitutions and edit distance, driven
    by editable YAML config files under `phishing_triage/configs/` (override or extend them
    with `--config-dir` or `PHISHING_TRIAGE_CONFIG`; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
  - Prompt-injection attempts addressed to an AI or analyzer across subject, body, HTML
    comments, hidden text, and attachment filenames.
  - Dangerous, double-extension, and archive attachments.
  - Password forms and mismatches between link text and link destination.
  - IP-literal URLs, punycode, URL shorteners, suspicious TLDs, excessive subdomains,
    credential-themed URL paths, and unencrypted HTTP URLs.
  - Social-engineering language.
- Threat-intelligence enrichment through VirusTotal API v3 (lookup-only GET requests) and
  URLhaus (URL, host, and payload-hash lookups), with retries, backoff, TTL caching in SQLite,
  and graceful degradation on errors or missing keys.
- Pluggable LLM reasoning behind an `LLMClient` interface: Google Gemini (default), local
  Ollama (`OLLAMA_MODEL` at `http://localhost:11434`), or `none` for heuristics and enrichment
  only. Select with `LLM_PROVIDER` or `--llm-provider`; `--no-llm` is an alias for `none`.
- Body redaction (`--redact-body`) that sends the LLM only headers, extracted indicators, and
  heuristic findings, never raw email body content or body-derived evidence snippets.
- Guardrail layer that prevents the LLM from lowering the verdict below the deterministic
  evidence margin and hard threat-intelligence evidence (exact URLhaus URL/payload matches and
  VirusTotal results at or above the configurable malicious-engine threshold), with
  `guardrail_override` and `guardrail_reason` recorded in the report. The deterministic verdict
  requires a high finding or a medium finding plus another independent signal for `SUSPICIOUS`;
  stacked weak signals cannot reach it on points alone. Low-confidence VirusTotal detections
  add `0` points, allowlisted and email-delivery domains skip host-level escalation, and LLM
  escalation is accepted only when backed by cited strong findings (`llm_escalated`, `llm_note`).
- Prompt-injection detection surfaced as `injection_detected` and a high-severity finding.
- Defanged human-readable and JSON output (for example `hxxps://evil[.]example`), case history
  (`--history`, `--show-case`), and a JSONL audit log with secret redaction.
- Evaluation harness comparing heuristics-only, heuristics-plus-enrichment, and full-LLM
  modes, with a rate-limited and resumable runner.
- Batch processing (`--batch FOLDER`) that recursively triages every `.eml` with a progress
  bar, reuses the SQLite cache, enforces VirusTotal free-tier limits with resumable checkpoint
  state, returns script-friendly exit codes (0 all safe, 1 any suspicious, 2 any malicious),
  and exports sanitized CSV, JSON, or JSONL summaries (`--export`/`--output-file`).
- Optional local Streamlit UI (`app.py`, installed with the `ui` extra) for uploading an `.eml`
  and viewing a verdict banner, evidence table, defanged IOCs, threat-intelligence results, and
  a JSON report download. It binds to localhost only, never logs email contents, never displays
  raw URLs, and warns when a non-`none` LLM provider is enabled.
- Optional local HTTP service (`phishing-triage serve`) with `POST /triage` for multipart
  `.eml` uploads or base64 JSON, requiring `SERVICE_TOKEN` in the `Authorization` header,
  binding to `127.0.0.1` by default, with upload size limits, request timeouts, and no body or
  token logging; see [docs/N8N.md](docs/N8N.md) for an n8n workflow example.
- Editable YAML detection configuration for brands, allowlists, reserved TLDs, trusted
  mail-service and tracking domains, keywords, lookalike substitutions, attachments, score
  weights, and verdict thresholds, plus `--explain` to show each finding's points and the
  threshold it crossed.

## Architecture

```mermaid
flowchart LR
    A[Email .eml] --> B[Parser<br/>static MIME/HTML]
    B --> C[IOC extractor<br/>URLs, domains, IPs, emails]
    C --> D[Heuristics<br/>headers, content, brands, attachments]
    D --> E[Enrichment<br/>VirusTotal + URLhaus<br/>cache, retries, rate limits]
    E --> F[LLM reasoning<br/>Gemini / Ollama / none]
    D -->|findings + score| F
    F --> G[Guardrail layer<br/>verdict floor from hard evidence]
    D -->|heuristic floor| G
    E -->|malicious indicators| G
    G --> H[Report<br/>JSON + readable summary]
    G --> I[(SQLite case history<br/>and enrichment cache)]
    G --> J[Audit log JSONL<br/>defanged and redacted]
```

The LLM is optional. If it is disabled, unconfigured, or fails, the pipeline falls back to a
deterministic verdict derived from heuristics and records `llm_used: false`. With provider
`none` (or `--no-llm`), the verdict comes from heuristics and enrichment only, and the report
states that no email content left the machine.

## Usage

Runtime data (SQLite cache/case history, JSON reports, and the audit log) is written to
`./phishing-triage-data` by default; override it with `--output-dir DIR` or
`PHISHING_TRIAGE_DATA_DIR`. All API keys are optional: missing keys skip enrichment or LLM
reasoning and fall back to heuristics and enrichment only.

```bash
# Full pipeline (enrichment + Gemini when keys are configured)
python -m phishing_triage samples/sample_phishing.eml

# Deterministic local run without API calls
python -m phishing_triage samples/sample_phishing.eml --no-enrich --no-llm

# Local Ollama provider with body-derived snippets redacted from the LLM prompt
python -m phishing_triage samples/sample_phishing.eml --no-enrich --llm-provider ollama --redact-body

# JSON report instead of the terminal summary
python -m phishing_triage samples/sample_benign.eml --json --no-enrich --no-llm

# Explain each finding's points and the threshold that was crossed
python -m phishing_triage samples/sample_phishing.eml --explain --no-enrich --no-llm

# Override/extend detection rules from a directory of YAML files
python -m phishing_triage samples/sample_phishing.eml --config-dir ./configs --no-enrich --no-llm

# Review stored case history
python -m phishing_triage --history
python -m phishing_triage --show-case 1

# Recursively triage a folder offline and export a sanitized CSV
python -m phishing_triage --batch path/to/eml-folder --no-enrich --no-llm \
  --export csv --output-file batch-results.csv

# JSON or JSONL export formats are also available
python -m phishing_triage --batch path/to/eml-folder --export json --output-file batch-results.json

# Optional local HTTP service (POST /triage); requires SERVICE_TOKEN and binds 127.0.0.1:8000
export SERVICE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m phishing_triage serve --no-enrich --no-llm
```

The `serve` command accepts raw `.eml` bytes as a multipart upload (field `file` or `email`)
or base64 JSON (`{"email_base64": "..."}`), returns the same defanged JSON report as
`--json`, and reuses the existing pipeline and guardrail unchanged. It refuses to start
without `SERVICE_TOKEN`; requests must send `Authorization: Bearer <SERVICE_TOKEN>`. It binds
to `127.0.0.1` by default; binding anywhere else requires an explicit `--host` flag and prints
a warning. Uploads default to a 5 MiB limit and requests to a 30 second timeout (override with
`--max-upload-bytes`/`--request-timeout` or the corresponding `SERVICE_*` environment
variables). See [docs/N8N.md](docs/N8N.md) for the API details and an example n8n workflow
(IMAP/Gmail trigger → HTTP Request → IF on verdict → Slack/email alert).

Batch mode processes `.eml` files recursively in deterministic relative-path order and shows a
progress bar. When VirusTotal is enabled, lookups use the existing SQLite cache and enforce the
free-tier limits (4 requests/minute, 500/day by default). Completed files and the daily request
count are checkpointed in `batch_state.json` under the data directory; if a quota stop occurs
the batch pauses with progress saved, and re-running the same command resumes without
reprocessing completed files.

Batch exit codes are `0` when all processed emails are `LIKELY_SAFE`, `1` when any is
`SUSPICIOUS` (or a quota stop/error leaves the batch incomplete), and `2` when any is
`MALICIOUS`. Exports use these columns:

`file, verdict, confidence, heuristic_score, guardrail_override, injection_detected, top_findings, defanged_iocs`

Exports never include raw URLs, query strings, fragments, or email/recipient addresses; URLs are
truncated to a defanged registered domain plus a short path and all indicators are defanged.
JSON and JSONL exports contain the same sanitized fields as structured records.

Useful options:

| Option | Purpose |
| --- | --- |
| `--batch FOLDER` | Recursively triage every `.eml` under `FOLDER` with a progress bar and resumable state. |
| `--export {csv,json,jsonl}` | Write sanitized batch results to `--output-file`. |
| `--output-file PATH` | Output path for `--export`. |
| `--json` | Print the full defanged JSON report to stdout (single-file mode); in batch mode print a JSON batch summary. |
| `--explain` | Print each heuristic finding with its points, the heuristic score, and the SUSPICIOUS/MALICIOUS threshold crossed. |
| `--no-enrich` | Skip VirusTotal and URLhaus lookups. |
| `--llm-provider {gemini,ollama,none}` | Select the LLM provider for this run (overrides `LLM_PROVIDER`). |
| `--no-llm` | Disable LLM reasoning; equivalent to `--llm-provider none`. |
| `--redact-body` | Send only headers, extracted indicators, and heuristic findings to the LLM; never raw body text or body-derived snippets. |
| `--output-dir DIR` | Directory for the SQLite cache/history, JSON reports, and audit log (default `./phishing-triage-data`). |
| `--db PATH` | Override only the SQLite cache/history database path. |
| `--audit-log PATH` | Override only the JSONL audit log path. |
| `--config-dir DIR` | Merge editable YAML detection config files from `DIR` over the bundled defaults (also `PHISHING_TRIAGE_CONFIG`; see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)). |
| `--history` | List recent triaged cases. |
| `--history-limit N` | Limit history rows shown (default 20). |
| `--show-case ID` | Print the stored JSON report for a case. |
| `serve` | Start the optional local HTTP service (`POST /triage`); requires `SERVICE_TOKEN`. |
| `--host HOST` | Bind host for `serve` (default `127.0.0.1`; non-loopback binds require `--host` and print a warning). |
| `--port PORT` | Bind port for `serve` (default `8000`, or `SERVICE_PORT`). |
| `--max-upload-bytes BYTES` | Maximum `.eml` upload size for `serve` (default 5 MiB, or `SERVICE_MAX_UPLOAD_BYTES`). |
| `--request-timeout SECONDS` | Per-request timeout for `serve` (default 30, or `SERVICE_REQUEST_TIMEOUT`). |

### Docker

Build an image and triage a mounted email file. The container runs as a non-root user. The
`.env` file is passed at runtime with `--env-file` and is never copied into the image; emails
are mounted at runtime under `/data` and are never baked into the image.

```bash
docker build -t phishing-triage .
docker run --rm --env-file .env -v "$PWD:/data" phishing-triage /data/email.eml
```

The optional `.env` file supplies API keys as environment variables. Omit `--env-file .env` if
you want a fully offline run (optionally adding `--no-enrich --no-llm` to the container
arguments). Runtime cache, reports, and audit logs are written inside the container unless you
mount or override the data directory.

To run the HTTP service from the image, keep it bound to `127.0.0.1` inside the container or
place it behind a TLS-terminating reverse proxy with firewall rules and authentication before
exposing the port beyond localhost. Never publish the plain-HTTP service directly to untrusted
networks.

### Streamlit UI (optional)

Install the optional `ui` extra and start Streamlit on localhost only:

```bash
pip install -e ".[ui]"   # or: pip install "phishing-triage[ui]"
streamlit run app.py --server.address 127.0.0.1 --server.port 8501
```

The repository includes `.streamlit/config.toml`, which binds Streamlit to `127.0.0.1` and
disables usage-statistics gathering by default. The app also refuses to render if Streamlit is
started with a non-loopback server address.

Upload an `.eml` file to see the verdict banner, heuristic evidence table, defanged IOCs,
threat-intelligence results, and a **Download JSON report** button. The UI reuses the existing
pipeline and guardrail, never fetches email URLs, never opens attachments, never logs email
contents, and defensively defangs all displayed/report text. If the configured LLM provider is
anything other than `none`, the app displays a warning that email content is sent to that
provider before triage; set `LLM_PROVIDER=none` (or use `--no-llm` in the CLI) to keep email
content local. The UI uses the same settings/data directory environment variables as the CLI.

### Sample output (synthetic samples only)

The following are abridged outputs from the repository's synthetic samples, run with
`--no-enrich --no-llm` so they are deterministic and make no network calls. With API keys
configured, the enrichment table and LLM rationale/citations are populated as well.

**`samples/sample_phishing.eml`**

```text
╭── Phishing Triage Verdict ──╮
│ MALICIOUS  (confidence 50%) │
╰─────────────────────────────╯
File: sample_phishing.eml
Heuristic score: 370 (MALICIOUS)
Reasoning: heuristic fallback (provider: none)
Privacy: No email content left the machine (LLM provider is none).

Rationale: LLM provider 'none': verdict derived from heuristics and enrichment only. No email content left the machine. Fallback verdict derived from heuristic score 370.

Heuristic findings (selected):
  dmarc_fail                  high    +30  DMARC authentication failed (dmarc=fail).
  spf_fail                    medium  +15  SPF authentication failed (spf=fail).
  dkim_fail                   low     +10  DKIM authentication failed (dkim=fail).
  reply_to_mismatch           medium  +15  Reply-To domain differs from From domain.
  display_name_spoofing       high    +25  Display name/address mismatch.
  lookalike_domain            high    +35  paypal-secure-login[.]tk imitates brand 'paypal'.
  display_name_impersonation  high    +35  Display name claims PayPal; sender domain is not PayPal's.
  dangerous_attachment_type   high    +35  invoice[.]pdf[.]exe
  double_extension_attachment high    +35  invoice[.]pdf[.]exe
  credential_form_in_body     high    +35  HTML <input type=password> found.
  link_text_mismatch          high    +25  Displayed PayPal link points to a different domain.
  ip_literal_url              medium  +20  URL uses a raw IP address.
  suspicious_tld              medium  +12  URL uses a TLD frequently abused for phishing.
  credential_keywords_in_url  low     +8  URL path contains credential-themed keywords.
  insecure_http_url           low     +5   URL uses unencrypted HTTP.
  social_engineering_language medium  +15  Urgency/account-suspension language detected.

Indicators (defanged, excerpt):
  url     hxxp://paypal-verify[.]tk/login
  domain  paypal-verify[.]tk
  email   alerts[@]paypal-secure-login[.]tk
  ip      203[.]0[.]113[.]10

Attachments (hashed only, never opened):
  invoice[.]pdf[.]exe | application/octet-stream | 22 bytes | <sha256>
```

**`samples/sample_injection.eml`**

```text
╭── Phishing Triage Verdict ───╮
│ SUSPICIOUS  (confidence 50%) │
╰──────────────────────────────╯
PROMPT INJECTION DETECTED: email text addressed to an AI/analyzer was ignored and treated as a
phishing indicator.
File: sample_injection.eml
Heuristic score: 40 (SUSPICIOUS)
Reasoning: heuristic fallback (provider: none)
Privacy: No email content left the machine (LLM provider is none).

Rationale: LLM provider 'none': verdict derived from heuristics and enrichment only. No email content left the machine. Fallback verdict derived from heuristic score 40.

Heuristic findings (selected):
  prompt_injection_attempt  high  +40  Email contains text addressed to an AI or analyzer,
                                       a strong phishing indicator.
```

**`samples/sample_benign.eml`**

```text
╭─── Phishing Triage Verdict ───╮
│ LIKELY_SAFE  (confidence 50%) │
╰───────────────────────────────╯
File: sample_benign.eml
Heuristic score: 0 (LIKELY_SAFE)
Reasoning: heuristic fallback (provider: none)
Privacy: No email content left the machine (LLM provider is none).

Rationale: LLM provider 'none': verdict derived from heuristics and enrichment only. No email content left the machine. Fallback verdict derived from heuristic score 0.

Indicators (defanged):
  email   alice[@]example[.]com
  domain  example[.]com
```

## Evaluation method

`eval/run_eval.py` runs the pipeline against labelled `.eml` files and compares three modes:

1. **Heuristics only** — no enrichment, no LLM.
2. **Heuristics + enrichment** — threat-intelligence lookups with caching, no LLM.
3. **Full pipeline (LLM)** — enrichment plus Gemini reasoning and the guardrail.

Labels live in `eval/labels.csv` with columns `filename,label`, where `label` is `phishing` or
`legit`. An optional gitignored `eval/labels.private.csv` can add private samples; when that file
or its emails are absent, the public set is evaluated and a "private samples not found,
skipping" note is printed. Sample files are discovered recursively under `samples/` (including
nested folders). Every public `.eml` must have a label, and every labelled public file must
exist; missing or ambiguous public entries are reported as errors rather than silently skipped.
Per-folder file counts are printed before the run.

For metrics, `MALICIOUS` and `SUSPICIOUS` count as predicted `phishing`, and `LIKELY_SAFE`
counts as predicted `legit`. The script reports a confusion matrix, accuracy, precision,
recall, false positive rate, and every misclassified email with the evidence that drove the
verdict, then saves Markdown results to `eval/results_<date>.md`.

```bash
# Offline run (no network calls; uses server-side cache only)
python eval/run_eval.py --offline

# Compare models via the full pipeline
python eval/run_eval.py --model flash
python eval/run_eval.py --model flash-lite
```

VirusTotal free-tier limits are enforced in the runner (4 requests/minute, 500/day by
default). Results are checkpointed in `eval/checkpoint.json` after each file so a quota stop
does not lose progress; re-running the same command resumes. Enrichment responses are cached
in SQLite (`eval/eval.sqlite` by default) to reduce repeated API calls. Use `--fresh` to ignore
previous completed checkpoint results, and `--labels`, `--private-labels`, `--samples-dir`,
`--output`, `--db`, `--checkpoint`, and `--audit-log` to override paths.

## Evaluation

### Development set (used for tuning)

The development set contains 7 emails (2 phishing, 5 legitimate), evaluated with Gemini
Flash-Lite, with 269 automated tests.

| Stage | Legitimate emails wrongly flagged |
| --- | ---: |
| First lookalike heuristic | 3 of 5 |
| After adding threat-intel enrichment | 4 of 5 |
| After weighting threat-intel evidence | 1 of 5 |
| After authentication-aware Return-Path scoring and email-delivery domain handling | 0 of 5 |

Phishing recall stayed at 100% on the development set only, and prompt-injection tests pass.
Each fix was a general rule rather than a per-email exception:

- Domain matching uses registered domains, never substring matching.
- Threat intelligence separates exact-URL evidence from host-level evidence.
- Single-engine and other below-threshold detections are ignored as low-confidence noise.
- Email-delivery infrastructure is treated as a category.
- Return-Path scoring is authentication-aware.
- LLM escalation is limited to cases supported by cited evidence.

### Held-out test, round 1

12 emails the rules had never seen (4 phishing/scam, 8 legitimate) from my own inbox were
evaluated with Gemini Flash-Lite after freezing the rules at git tag `holdout-baseline`, with no
rule changes afterwards.

| Outcome | Count |
| --- | ---: |
| Phishing/scam emails caught | 0 of 4 |
| Legitimate emails wrongly flagged | 3 of 8 |

The sample is tiny, so counts matter more than percentages. Causes are under investigation.

## Limitations

The development set is tiny and was used for tuning. Results on the development set should not
be read as real-world accuracy. Held-out round 1 is done and shows the development numbers do
not generalise; fixes will be re-tested on a fresh set of emails (round 2). The LLM adds
explanations and may only escalate the verdict with cited evidence. This is a triage aid, not a
replacement for a security team. See [SECURITY.md](SECURITY.md) for the threat model and
responsible-use notes.

- This is static triage, not sandbox detonation. It does not render HTML, execute scripts, open
  attachments, unpack archives, or observe runtime behavior.
- Authentication results are parsed from headers in the `.eml` and used heuristically; the tool
  does not itself perform cryptographic SPF/DKIM/DMARC validation, and headers can be forged.
- Heuristics are opinionated and English-centric. Brand and common-word configuration is
  finite; novel lookalikes, obfuscated injection text, encoded content, or non-English social
  engineering can be missed or misclassified.
- Prompt-injection detection is pattern-based. Novel phrasing may evade detection, though the
  guardrail still prevents the LLM from lowering a verdict below hard evidence.
- The guardrail only prevents lowers below the evidence floor; it does not make the LLM
  infallible, and it may raise but not second-guess an overly aggressive verdict.
- Local Ollama quality and latency depend on the chosen local model, and the Ollama server must
  be running at `http://localhost:11434` (or the configured `OLLAMA_BASE_URL`) for provider
  `ollama` to succeed.
- Reputation enrichment depends on third-party services and API keys. Missing keys, quota
  limits, or provider errors degrade gracefully but reduce coverage; reputation data can lag.
- Parsing caps (`500,000` HTML characters, `200,000` stored body characters, and a per-type IOC
  limit) protect against oversized input but may truncate very large or maliciously padded
  messages.
- Evaluation uses a small labelled corpus and is not a statistically representative benchmark.
  Offline results do not exercise live API or LLM behavior.
- Local SQLite case history, reports, batch state, exports, and audit logs can contain sensitive
  triage data; apply your organization's retention and access controls.
- Out of scope for the core tool: sandbox detonation, built-in live mailbox polling,
  automatic message deletion/quarantine, custom machine-learning models, and multi-user
  dashboards. The optional local HTTP service is a single-token loopback API; mailbox and
  Slack/email integration is provided externally (see [docs/N8N.md](docs/N8N.md)) and does
  not add TLS or multi-user controls.

## Roadmap

- Add richer header validation and optional cryptographic authentication checks.
- Expand configurable brand lists, localized social-engineering patterns, and
  obfuscation-aware injection detection.
- Add more enrichment providers and quota-aware scheduling improvements.
- Build a larger, more diverse labelled evaluation corpus and add confidence calibration.
- Add optional static attachment inspection (metadata and embedded indicators) without
  execution.
- Provide an opt-in local dashboard or UI over the existing SQLite case store.
- Explore opt-in sandbox detonation as a separate, isolated service for high-risk samples.
