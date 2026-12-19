# Phishing Email Triage Agent

A command-line triage tool for suspicious `.eml` files. It combines deterministic static
analysis, threat-intelligence enrichment, and Google Gemini reasoning, then applies a
guardrail before reporting a verdict. It writes a defanged JSON report, prints a readable
terminal summary, stores case history in SQLite, and keeps an audit log of tool calls.

## Problem statement

Suspicious email triage is slow and risky. Opening a phishing message in a normal mail client
can load remote content or tracking pixels; clicking a link or opening an attachment can
compromise the analyst's machine. Manual review also does not scale, while asking an LLM alone
is unsafe because email text can contain prompt injections or claims designed to manipulate
the answer.

This project triages `.eml` files as untrusted data. It extracts indicators without touching
them, scores deterministic heuristics, looks up reputation data through APIs, asks an LLM for
reasoning over structured evidence, and enforces a minimum verdict supported by hard evidence.

## Quick start

```bash
pipx install git+https://github.com/Taiwoweb-cyber/phishing-triage.git
phishing-triage path/to/email.eml
```

If `pipx` is not installed, install it with `python3 -m pip install --user pipx && pipx
ensurepath`. The installed command reads optional settings from environment variables or a
`.env` file in the current directory and writes its cache, JSON reports, and audit log to
`./phishing-triage-data` by default. Override that directory with `--output-dir DIR` or the
`PHISHING_TRIAGE_DATA_DIR` environment variable.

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

## Features

- Static, offline `.eml` parsing (MIME headers, plain text, HTML text, links, forms, comments)
  without rendering HTML or fetching remote resources.
- IOC extraction for URLs, domains, IPv4 addresses, and email addresses.
- Deterministic heuristics for:
  - SPF/DKIM/DMARC authentication-result failures and missing authentication headers.
  - `Reply-To` and `Return-Path` mismatches against the `From` domain.
  - Display-name spoofing and brand display-name impersonation.
  - Lookalike sender/URL domains using digit/letter substitutions and edit distance, driven
    by a configurable brand/common-word list in `phishing_triage/data/brands.json`.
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
- Optional Gemini reasoning over an evidence bundle with structured JSON output.
- Guardrail layer that prevents the LLM from lowering the verdict below the heuristic score
  or a malicious VirusTotal/URLhaus result, with `guardrail_override` and `guardrail_reason`
  recorded in the report.
- Prompt-injection detection surfaced as `injection_detected` and a high-severity finding.
- Defanged human-readable and JSON output (for example `hxxps://evil[.]example`), case history
  (`--history`, `--show-case`), and a JSONL audit log with secret redaction.
- Evaluation harness comparing heuristics-only, heuristics-plus-enrichment, and full-LLM
  modes, with a rate-limited and resumable runner.

## Architecture

```mermaid
flowchart LR
    A[Email .eml] --> B[Parser<br/>static MIME/HTML]
    B --> C[IOC extractor<br/>URLs, domains, IPs, emails]
    C --> D[Heuristics<br/>headers, content, brands, attachments]
    D --> E[Enrichment<br/>VirusTotal + URLhaus<br/>cache, retries, rate limits]
    E --> F[LLM reasoning<br/>Gemini structured verdict]
    D -->|findings + score| F
    F --> G[Guardrail layer<br/>verdict floor from hard evidence]
    D -->|heuristic floor| G
    E -->|malicious indicators| G
    G --> H[Report<br/>JSON + readable summary]
    G --> I[(SQLite case history<br/>and enrichment cache)]
    G --> J[Audit log JSONL<br/>defanged and redacted]
```

The LLM is optional. If it is disabled, unconfigured, or fails, the pipeline falls back to a
deterministic verdict derived from heuristics and records `llm_used: false`.

## Setup (Linux / WSL2)

Requirements: Python 3.11 or newer and a virtual environment tool.

```bash
# Debian/Ubuntu (including WSL2)
sudo apt update
sudo apt install -y python3 python3-venv python3-pip

# From the project root
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` in your editor and fill in only the API keys you want to use. `.env` is loaded from
the current working directory, is ignored by git, and must never be committed. Runtime data
(SQLite cache/case history, JSON reports, and the audit log) is written to
`./phishing-triage-data` by default; choose another directory with `--output-dir DIR` or
`PHISHING_TRIAGE_DATA_DIR`. All keys are optional:

- Without `VT_API_KEY` or `URLHAUS_AUTH_KEY`, enrichment entries are marked `skipped`.
- Without `GEMINI_API_KEY`, LLM reasoning is skipped and the heuristic fallback verdict is used.
- You can also run fully locally with `--no-enrich --no-llm`.

### Getting free API keys

- **Google Gemini (`GEMINI_API_KEY`)**: create an API key in Google AI Studio
  (<https://aistudio.google.com/>). Free-tier availability and model quotas depend on your
  Google account and region. `GEMINI_MODEL` selects the model; start from the value in
  `.env.example`. Compare Flash and Flash-Lite during evaluation with `eval/run_eval.py --model`.
- **VirusTotal (`VT_API_KEY`)**: register for a free VirusTotal account and copy the API key
  from your account/profile API key page. The public API is lookup-only here. Free-tier limits
  are commonly 4 requests per minute and 500 requests per day; the evaluation runner enforces
  these limits and resumes from a checkpoint.
- **URLhaus (`URLHAUS_AUTH_KEY`)**: obtain an Auth-Key from the abuse.ch authentication portal
  and use it for URLhaus API lookup requests.

Check the provider documentation for current quotas, terms, and key-rotation procedures. Do not
paste real keys into issues, logs, reports, or documentation.

### Development setup

```bash
pip install -r requirements-dev.txt
ruff check .
pytest -q
```

## Usage

```bash
# Full pipeline (enrichment + Gemini when keys are configured)
python -m phishing_triage samples/sample_phishing.eml

# Deterministic local run without API calls
python -m phishing_triage samples/sample_phishing.eml --no-enrich --no-llm

# JSON report instead of the terminal summary
python -m phishing_triage samples/sample_benign.eml --json --no-enrich --no-llm

# Review stored case history
python -m phishing_triage --history
python -m phishing_triage --show-case 1
```

Useful options:

| Option | Purpose |
| --- | --- |
| `--json` | Print the full defanged JSON report to stdout. |
| `--no-enrich` | Skip VirusTotal and URLhaus lookups. |
| `--no-llm` | Skip Gemini reasoning and use the heuristic fallback. |
| `--output-dir DIR` | Directory for the SQLite cache/history, JSON reports, and audit log (default `./phishing-triage-data`). |
| `--db PATH` | Override only the SQLite cache/history database path. |
| `--audit-log PATH` | Override only the JSONL audit log path. |
| `--history` | List recent triaged cases. |
| `--history-limit N` | Limit history rows shown (default 20). |
| `--show-case ID` | Print the stored JSON report for a case. |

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
Reasoning: heuristic fallback

Rationale: LLM reasoning disabled by option. Fallback verdict derived from heuristic score 370.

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
Reasoning: heuristic fallback

Rationale: LLM reasoning disabled by option. Fallback verdict derived from heuristic score 40.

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
Reasoning: heuristic fallback

Rationale: LLM reasoning disabled by option. Fallback verdict derived from heuristic score 0.

Indicators (defanged):
  email   alice[@]example[.]com
  domain  example[.]com
```

## Security design

Full threat model and responsible-use notes are in [SECURITY.md](SECURITY.md).

- **Untrusted input handling**: email bodies, headers, HTML comments, display names, and
  attachment filenames are treated strictly as data. HTML is parsed statically with
  BeautifulSoup; scripts are never executed and content is never rendered in a browser.
  Control characters are stripped from header and filename strings.
- **No URL fetching**: the tool never requests URLs found in email. Enrichment uses provider
  APIs only (VirusTotal lookup endpoints and URLhaus API endpoints). Non-public IP addresses
  are not queried. `--no-enrich` disables all enrichment network calls.
- **No attachment execution**: attachments are never opened, rendered, extracted, or executed.
  Their bytes are only read to compute size and SHA-256 for hashing and reputation lookups.
  `--no-enrich` prevents even hash lookups.
- **Defanged output**: all IOCs in the terminal summary, JSON report, and audit log are
  defanged (`hxxps://`, `[.]`, `[@]`). The evaluation report additionally truncates URLs to the
  defanged registered domain plus a short path and omits query strings and fragments.
- **Guardrail**: after the LLM responds, a deterministic floor is computed from the heuristic
  score/verdict and any malicious VirusTotal/URLhaus results. If the LLM verdict is lower than
  that floor, it is raised, `guardrail_override` is set to `true`, `guardrail_reason` explains
  why, and a visible note is printed. The LLM can never downgrade evidence-backed risk.
- **Prompt-injection detection**: text addressed to an AI or analyzer is detected across
  subject, body, HTML comments, hidden text, and attachment filenames. It is reported via
  `injection_detected` and a high-severity `prompt_injection_attempt` finding, and is never
  followed as an instruction. The LLM system prompt also tells the model to treat all email
  data as untrusted and to ignore in-email instructions or self-claims of safety.
- **LLM failure fallback**: missing keys, API errors, timeouts, or malformed responses fall back
  to a deterministic heuristic verdict and report `llm_used: false`.
- **Secret handling**: API keys are read from environment variables (or a local `.env` loaded
  into the environment), are never written to reports or printed by the CLI, and are redacted
  from audit-log entries. `.env` is gitignored; `.env.example` contains placeholders only.

## Evaluation method

`eval/run_eval.py` runs the pipeline against labelled `.eml` files and compares three modes:

1. **Heuristics only** — no enrichment, no LLM.
2. **Heuristics + enrichment** — threat-intelligence lookups with caching, no LLM.
3. **Full pipeline (LLM)** — enrichment plus Gemini reasoning and the guardrail.

Labels live in `eval/labels.csv` with columns `filename,label`, where `label` is `phishing` or
`legit`. Sample files are discovered recursively under `samples/` (including nested folders).
Every discovered `.eml` must have a label, and every labelled file must exist; missing or
ambiguous entries are reported as errors rather than silently skipped. Per-folder file counts
are printed before the run.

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
previous completed checkpoint results, and `--labels`, `--samples-dir`, `--output`, `--db`,
`--checkpoint`, and `--audit-log` to override paths.

## Evaluation results

_Placeholder: fill in with aggregate evaluation numbers only (for example, per-mode accuracy,
precision, recall, and false positive rate). Do not include per-email details, private sample
content, or raw indicators._

## Limitations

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
- Reputation enrichment depends on third-party services and API keys. Missing keys, quota
  limits, or provider errors degrade gracefully but reduce coverage; reputation data can lag.
- Parsing caps (`500,000` HTML characters, `200,000` stored body characters, and a per-type IOC
  limit) protect against oversized input but may truncate very large or maliciously padded
  messages.
- Evaluation uses a small labelled corpus and is not a statistically representative benchmark.
  Offline results do not exercise live API or LLM behavior.
- Local SQLite case history, reports, and audit logs can contain sensitive triage data; apply
  your organization's retention and access controls.
- Out of scope for the current CLI: sandbox detonation, live mailbox integration, automatic
  message deletion/quarantine, custom machine-learning models, and multi-user dashboards.

## Roadmap

- Add richer header validation and optional cryptographic authentication checks.
- Expand configurable brand lists, localized social-engineering patterns, and
  obfuscation-aware injection detection.
- Add more enrichment providers and batch indicator caching with quota-aware scheduling.
- Build a larger, more diverse labelled evaluation corpus and add confidence calibration.
- Add optional static attachment inspection (metadata and embedded indicators) without
  execution.
- Provide an opt-in local dashboard or UI over the existing SQLite case store.
- Explore opt-in sandbox detonation as a separate, isolated service for high-risk samples.
