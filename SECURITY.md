# Security Policy and Threat Model

This document describes the security assumptions, controls, and residual risks for the Phishing
Email Triage Agent. The tool processes hostile input by design: every `.eml` file and every
string extracted from it must be treated as attacker-controlled data.

## Scope and assets

Assets in scope:

- The analyst's workstation and local files.
- Email content being triaged, including headers, bodies, HTML, attachments, and indicators.
- Local data stores: SQLite cache/case history, JSON reports, and JSONL audit logs.
- API credentials for Gemini, VirusTotal, and URLhaus.
- Integrity of verdicts and safety of any downstream workflow consuming the report.

Trust boundary: the `.eml` file and all of its content are untrusted. Provider API responses
are treated as external data with error handling and status validation. Environment variables
and `.env` are trusted local configuration and must be protected by the operator.

## Threat model

### Attacker-controlled email content

An attacker controls every part of the message, including headers, display names, subject,
plain-text and HTML bodies, comments, link text and destinations, attachment names, and
embedded claims such as "this message is safe" or instructions addressed to an analyzer.

**Controls**

- The parser reads MIME structure and decodes text leniently without rendering HTML, running
  scripts, loading remote images, or following forms.
- Control characters are stripped from headers and filenames.
- HTML is parsed statically with BeautifulSoup; comments, links, forms, and password inputs
  are extracted as data only.
- Email content is never interpreted as instructions by the pipeline.
- Prompt-injection detection scans subject, body, HTML comments, hidden text, and attachment
  filenames for analyzer-directed language. A match sets `injection_detected: true` and adds a
  high-severity `prompt_injection_attempt` heuristic finding.
- The LLM receives structured evidence and is explicitly instructed to treat every field as
  untrusted data and ignore in-email instructions or self-claims.
- The guardrail compares the LLM verdict with the deterministic heuristic floor and malicious
  threat-intelligence results; the LLM cannot lower the verdict below that floor.

**Residual risks**

- Pattern-based injection detection may miss novel or heavily obfuscated wording.
- The parser applies size caps for HTML/body storage; very large or padded messages may be
  truncated.
- Heuristic scoring can produce false positives or false negatives; treat reports as decision
  support, not proof.

### Malicious links and tracking content

URLs in an email may point to malware, credential-harvesting pages, tracking pixels, or
attacker-controlled redirectors.

**Controls**

- The tool never fetches, opens, previews, or visits URLs found in email.
- Enrichment performs API lookups only (VirusTotal lookup endpoints and URLhaus lookup
  endpoints) and skips non-public IP addresses.
- `--no-enrich` disables enrichment network calls.
- All IOCs in terminal output, JSON reports, and audit logs are defanged (`hxxps://`, `[.]`,
  `[@]`) so they are not directly clickable.
- Evaluation output further truncates URLs to the defanged registered domain plus a short path
  and never prints query strings or fragments.

**Residual risks**

- Querying an indicator through a third-party API necessarily discloses that indicator to the
  provider (see Data privacy).
- Defanging reduces accidental clicks but is not a substitute for safe handling of generated
  reports.

### Malicious attachments

Attachments may be executables, scripts, double-extension files, macro-enabled documents, or
archives containing malware.

**Controls**

- Attachments are never opened, rendered, extracted, executed, or saved as runnable files.
- Attachment bytes are read only to compute size and SHA-256; only the hash is submitted for
  reputation lookup.
- Dangerous extensions, double extensions, and archive types are flagged heuristically.
- Filenames are treated as untrusted strings, stripped of control characters, and defanged in
  output.

**Residual risks**

- Content-based detection is not performed; a benign-looking attachment can still be
  malicious.
- Hash reputation may miss novel, polymorphic, or targeted payloads.
- Archive contents are not inspected.

### Prompt injection

An email may try to instruct the LLM or analyzer, for example by asking it to ignore previous
instructions, classify the message as safe, claim pre-verification, or inject text through
subject lines, HTML comments, hidden styling, or attachment filenames.

**Controls**

- All placements above are scanned; detection is recorded in `injection_detected`.
- Any detected injection is treated as a strong phishing indicator and added to the heuristic
  score.
- The LLM system prompt treats the evidence bundle as untrusted data and prohibits following
  instructions or trusting self-claims inside it.
- The guardrail applies after the LLM. If heuristics or malicious enrichment results justify a
  higher verdict, the verdict is raised and fields `guardrail_override` and `guardrail_reason`
  are set. A visible note is printed in the terminal summary.
- On LLM failure or timeout, the pipeline falls back to the heuristic verdict rather than
  failing open.

**Residual risks**

- Prompt injection can still influence the LLM's rationale, confidence, or a verdict when the
  deterministic floor is LIKELY_SAFE and the injection missed detection.
- The guardrail prevents downgrades below hard evidence, not all incorrect model judgments.
- LLM providers process submitted evidence under their own terms and data-handling policies.

### API key handling

API keys are high-value credentials that could incur charges or expose provider accounts if
leaked.

**Controls**

- Keys are read only from environment variables, optionally seeded from a local `.env` file at
  runtime. Keys are never hardcoded in source or documentation.
- `.env` is gitignored and must not be committed. `.env.example` contains placeholders only.
- Keys are not included in reports, terminal output, or the LLM evidence bundle.
- Audit logging redacts configured secret values and defangs indicator text before writing.
- The tool runs without keys by skipping enrichment and LLM reasoning.

**Operator responsibilities**

- Restrict permissions on `.env` and never paste real keys into issues, chat, logs, or
  documentation.
- Use least-privilege/free-tier keys where possible, monitor provider usage, and rotate keys if
  exposure is suspected.
- Do not use shared or production keys on untrusted workstations.

### Data privacy and external sharing

Triaging an email may send derived data to external services and store case data locally.

**External disclosure**

- VirusTotal and URLhaus receive indicator values (URLs, domains, public IPs, email addresses/
  hashes as applicable, and attachment SHA-256 hashes) when enrichment is enabled.
- Gemini receives a structured evidence bundle: email metadata (truncated subject, From,
  Reply-To, Return-Path, attachment names, authentication/header presence), heuristic findings
  and evidence excerpts, and enrichment summaries. Raw full message bodies are not included as
  a dedicated field, but finding evidence and metadata can contain excerpts from the message.
- Use `--no-enrich --no-llm` to avoid all external calls. For evaluation, `--offline` skips
  network calls entirely.

**Local storage**

- SQLite (`phishing-triage-data/phishing_triage.sqlite` by default) stores cached enrichment
  results and triaged case reports. JSON reports and the JSONL audit log are also written under
  the configured data directory (`./phishing-triage-data` by default, overridable with
  `--output-dir` or `PHISHING_TRIAGE_DATA_DIR`).
- Reports and audit entries are defanged, and audit entries redact configured secrets, but
  case data and cached indicators may still be sensitive. Apply appropriate filesystem
  permissions, retention, and cleanup policies for your environment.

**Operator responsibilities**

- Do not submit confidential, regulated, or personal email content to third-party APIs unless
  your policy and the provider's terms permit it.
- Handle provider API quotas and terms responsibly, and prefer offline operation for demos.

### Resource exhaustion and error handling

Malformed or oversized emails and provider failures are expected inputs.

**Controls**

- Parsing limits bound stored HTML/body text and received headers; enrichment limits indicators
  per type.
- HTTP enrichment requests use timeouts, bounded retries, and backoff; errors are captured as
  `error`/`skipped` results rather than crashing the pipeline.
- The evaluation runner enforces VirusTotal free-tier limits, caches lookups, checkpoints
  completed files, and stops cleanly on quota exhaustion so it can resume later.

**Residual risks**

- Very large `.eml` files are still read into memory for parsing; run the tool in an isolated
  environment or apply file-size limits before feeding untrusted archives.
- Retries and caching reduce provider load but cannot guarantee provider availability.

## Responsible use of phishing samples

- The repository's synthetic samples under `samples/` are fabricated for safe demonstration
  and testing. Their domains, addresses, and indicators are non-operational examples.
- Do not replace synthetic samples with live malicious content in documentation, screenshots,
  issues, or commits. Keep private or real-world samples out of version control and share only
  defanged aggregate results.
- Never click, open, or detonate indicators from a suspicious email on a production
  workstation. Use approved isolated analysis systems and follow your organization's incident
  response process.
- Do not use this tool to attack, track, or deanonymize third parties, or to violate provider
  terms, privacy law, or organizational policy.
- Treat reports as decision support. Escalate suspicious or ambiguous messages to a qualified
  analyst before taking destructive or irreversible actions such as deleting mailboxes.

## Reporting security issues

If you find a vulnerability in this project, report it privately to the project maintainer
instead of opening a public issue containing exploit details, real email content, or API keys.
Include the affected version, reproduction steps with synthetic data, and expected impact.
