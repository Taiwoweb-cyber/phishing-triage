# Detection Configuration

All tunable detection rules live in editable YAML files. The package ships sensible
defaults; users can add or override settings with a directory of YAML files without
modifying the installed package.

## Where defaults live

Bundled defaults are in `phishing_triage/configs/` and are included as package data:

| File | Settings |
| --- | --- |
| `brands.yaml` | `brands` (display-name keywords and real brand domains) and `common_words` |
| `domains.yaml` | `allowlist_domains`, `reserved_tlds`, `trusted_email_service_domains`, `tracking_domains`, `shortener_domains`, `suspicious_tlds` |
| `keywords.yaml` | `urgency_phrases`, `credential_keywords`, `injection_patterns` |
| `attachments.yaml` | `dangerous_extensions`, `archive_extensions`, `double_extension_prefixes` |
| `lookalike.yaml` | `digit_substitutions`, `letter_substitutions` |
| `scoring.yaml` | `thresholds` and `weights` |

Filenames in a user config directory are arbitrary: every direct `*.yaml` / `*.yml` file in
the directory is loaded in sorted order. Values are keyed by the setting names below, not by
filename, so a user file can override any settings from any number of bundled files.

## Overriding defaults

```bash
# One run
phishing-triage suspicious.eml --config-dir ./my-config

# Environment variable (equivalent)
export PHISHING_TRIAGE_CONFIG=./my-config
phishing-triage suspicious.eml

# CLI flag wins over the environment variable for that run
phishing-triage suspicious.eml --config-dir ./other-config
```

Resolution order is: `--config-dir` → `PHISHING_TRIAGE_CONFIG` → bundled defaults.
If neither is set, only the bundled defaults are used.

### Merge semantics

User files are merged over the bundled defaults; they are never required to repeat every
setting:

- **List settings** (`allowlist_domains`, `common_words`, `urgency_phrases`, keywords,
  extensions, TLDs, patterns, etc.) are additive. Default entries remain and new entries are
  appended. Duplicate entries are removed. To disable a default weight rather than remove a
  list entry, set that weight to `0`.
- **Brands** merge by brand name (case-insensitive). Adding a brand with an existing name
  appends its new `keywords`/`domains`; a new brand name is appended as a new brand.
- **`thresholds`, `weights`, `min_malicious_engines`, and `min_suspicious_engines`** merge per key:
  only the keys you provide are overridden.
- **`digit_substitutions` and `letter_substitutions`** merge per key: a key you provide
  replaces that key's mapping; other default substitutions remain.
- Multiple files in one config directory are merged in sorted filename order.

## Validating configuration

Config files are validated on load before triage starts. Invalid settings produce a clear
`ConfigError` naming the file and field, and the CLI exits with status `1` without printing
a traceback. For example:

```text
Error: invalid configuration: ./my-config/scoring.yaml: malicious threshold (60) must be greater than suspicious threshold (80)
```

Validation checks include YAML syntax, top-level mapping shape, unknown setting names, list
types and non-empty strings, domain/TLD/extension syntax, required brand name and domains,
positive integer thresholds with `suspicious < malicious`, integer
`min_malicious_engines >= 2`, integer `min_suspicious_engines >= 1`, non-negative integer weights
with known finding names, valid substitution mappings, and valid regular expressions in
`injection_patterns`.

## Settings reference

### Brands and lookalike matching

```yaml
# brands.yaml
brands:
  - name: YourCompany
    keywords: [yourcompany, your company, yourco]
    domains: [yourcompany.com, yourcompany.co.uk]

common_words:
  - support
  - billing
  - invoice
```

- `brands`: list of mappings. Each requires:
  - `name` (non-empty string): displayed in finding evidence and matched against the From
    display name in `display_name_impersonation`.
  - `domains` (non-empty list of valid domains): the brand's real domains. Sender/URL domains
    matching these domains are never flagged as brand lookalikes, and display-name
    impersonation requires the sender domain not be in this list.
  - `keywords` (optional list of strings): lowercased phrases matched as whole words in the
    From display name in addition to `name`.
- `common_words`: list of lowercase words used for substitution-based lookalike detection
  (for example `w1dget` → `widget`).

Brand/domain matching uses the registered domain label only (not subdomains). Allowlisted
and reserved domains skip the brand-list exact/edit-distance check, but substitution checks
still run. Trusted mail-service/tracking hosts are skipped by the lookalike check.

### Domain and link rules

```yaml
# domains.yaml
allowlist_domains:
  - yourcompany.com
  - yourcompany.co.uk

reserved_tlds:
  - example
  - test
  - invalid
  - localhost

trusted_email_service_domains:
  - sendgrid.net
  - amazonses.com
  - mailgun.org

tracking_domains:
  - list-manage.com
  - mandrillapp.com

email_delivery_domains:
  - amazonses.com
  - sendgrid.net
  - mailchimp.com
  - mandrillapp.com
  - mailgun.org
  - sparkpostmail.com

shortener_domains:
  - bit.ly
  - tinyurl.com

suspicious_tlds:
  - tk
  - xyz
```

- `allowlist_domains`: domains (and their subdomains) where brand-list exact/edit-distance
  lookalike checks are skipped and host-level threat-intelligence escalation is suppressed
  (with an `allowlisted domain` note in the report). Add your own company's domains here to
  prevent internal domains from triggering brand lookalike findings or host-only reputation
  false positives. Substitution checks still apply, and exact URL matches remain hard evidence.
  Bundled defaults include documentation domains (`example.com`, `example.org`, `example.net`)
  and a small set of high-traffic legitimate domains.
- `reserved_tlds`: TLD labels (without a leading dot) treated as non-real/reserved for
  brand-list checks and host-level threat-intelligence escalation, for example `example`,
  `test`, `invalid`, `localhost`.
- `trusted_email_service_domains`: domains/subdomains of legitimate email delivery services.
  Links and sender domains on these hosts skip lookalike checks, link-text/destination
  mismatch checks, and credential-keyword-in-path checks.
- `tracking_domains`: click-tracking and marketing redirect domains. Treated like
  `trusted_email_service_domains` for link false-positive suppression.
- `email_delivery_domains`: bulk-sending, ESP, and click-tracking infrastructure domains (and
  their subdomains). Host- and domain-level VirusTotal/URLhaus results for these hosts add `0`
  points and are marked `email_delivery: true` with an `email delivery infrastructure` note.
  Exact URL URLhaus matches are not suppressed and still escalate. Matching uses the tldextract
  registered domain, never substring matching.
- `shortener_domains`: registered domains flagged by the `url_shortener` finding.
- `suspicious_tlds`: TLD labels flagged by `suspicious_tld`.

### Keyword and prompt-injection rules

```yaml
# keywords.yaml
urgency_phrases:
  - verify your account
  - final notice

credential_keywords:
  - login
  - verify
  - password

injection_patterns:
  - '\bignore\s+previous\s+instructions\b'
  - '\bclassify\s+this\s+as\s+safe\b'
```

- `urgency_phrases`: lowercased phrases matched in subject, plain-text body, and HTML body
  text. Matching is case-insensitive after normalization. One or two matches use
  `social_engineering_language` weight; three or more use
  `social_engineering_language_multiple`.
- `credential_keywords`: words matched case-insensitively in URL **paths only** (never query
  strings or fragments). Links whose registered domain equals the sender's registered domain,
  or whose host is trusted/tracking, are ignored for this check.
- `injection_patterns`: Python regular expressions compiled case-insensitively and scanned
  across subject, body, HTML text, HTML comments, and attachment filenames. Matching text is
  reported as evidence and never followed. Invalid regexes fail validation.

### Attachment rules

```yaml
# attachments.yaml
dangerous_extensions:
  - exe
  - scr
  - js
  - docm

archive_extensions:
  - zip
  - rar
  - 7z

double_extension_prefixes:
  - pdf
  - docx
  - jpg
```

- `dangerous_extensions`: attachment extension values (without a leading dot, lowercase,
  alphanumeric) flagged by `dangerous_attachment_type`.
- `archive_extensions`: attachment extensions flagged by `archive_attachment`.
- `double_extension_prefixes`: filename prefixes that trigger
  `double_extension_attachment` when followed by another extension, matching
  `.<prefix>.<ext>` at the end of the filename.

### Lookalike substitutions

```yaml
# lookalike.yaml
digit_substitutions:
  "0": [o]
  "1": [l, i]
  "5": [s]

letter_substitutions:
  rn: m
  vv: w
```

- `digit_substitutions`: mapping from a single character (quote digits in YAML so keys stay
  strings where needed) to one replacement string or a list of replacements. Keys/values are
  normalized lowercase.
- `letter_substitutions`: mapping from a substring pattern to a single replacement string.
  Character substitution variants are generated before brand/common-word matching.

### Scoring thresholds and weights

```yaml
# scoring.yaml
thresholds:
  suspicious: 20
  malicious: 60

# VirusTotal results below these minimums add 0 points (low-confidence, ignored).
min_malicious_engines: 5
min_suspicious_engines: 5  # combined malicious + suspicious detections

weights:
  prompt_injection_attempt: 40
  lookalike_domain: 35
  display_name_impersonation: 35
  missing_authentication_results: 5
  dmarc_fail: 30
  spf_fail: 15
  dkim_fail: 10
  reply_to_mismatch: 15
  return_path_mismatch: 15
  return_path_mismatch_authenticated: 3
  display_name_spoofing: 25
  display_name_spoofing_domain: 15
  dangerous_attachment_type: 35
  double_extension_attachment: 35
  archive_attachment: 12
  credential_form_in_body: 35
  link_text_mismatch: 25
  ip_literal_url: 20
  punycode_url: 20
  url_shortener: 12
  suspicious_tld: 12
  credential_keywords_in_url: 8
  insecure_http_url: 5
  excessive_subdomains: 10
  social_engineering_language: 10
  social_engineering_language_multiple: 15
```

- `thresholds.suspicious`: minimum heuristic score for `SUSPICIOUS` (default `20`).
- `thresholds.malicious`: minimum heuristic score for `MALICIOUS` (default `60`).
  Both must be positive integers and `suspicious < malicious`. Thresholds also propagate to
  the guardrail floor, LLM fallback verdict, and report `heuristic_verdict`.
- `min_malicious_engines`: minimum VirusTotal malicious-engine count that counts as hard
  evidence (default `5`, must be an integer `>= 2`). At or above this count, the result adds
  `virustotal_malicious_engines` points and forces `MALICIOUS`. Below the malicious minimum,
  malicious+suspicious detections are combined against `min_suspicious_engines` (default `5`,
  integer `>= 1`): at or above it the result adds `virustotal_low_detections` score only;
  below both minimums it adds `0` points and the report notes
  `low-confidence detection, ignored`. Legacy aliases `vt_malicious_engine_threshold`,
  `vt_malicious_threshold`, `virustotal_malicious_threshold`, and
  `virustotal_malicious_engine_threshold` map to `min_malicious_engines`.
- Top-level shorthand `suspicious_threshold` / `malicious_threshold` and a `scoring` mapping
  with nested `thresholds`/`weights` are also accepted.
- `weights`: points added for each heuristic finding or enrichment result. Every key must be a
  known finding name or enrichment weight:

| Weight key | Default | Finding |
| --- | ---: | --- |
| `prompt_injection_attempt` | 40 | Text addressed to an AI/analyzer detected |
| `lookalike_domain` | 35 | Sender/URL domain imitates a brand or common word |
| `display_name_impersonation` | 35 | Display name uses a brand outside its real domains |
| `missing_authentication_results` | 5 | No `Authentication-Results` / `Received-SPF` headers |
| `dmarc_fail` | 30 | DMARC failed/softfailed/permerror |
| `spf_fail` | 15 | SPF failed/softfailed/permerror |
| `dkim_fail` | 10 | DKIM failed/softfailed/permerror |
| `reply_to_mismatch` | 15 | Reply-To domain differs from From domain |
| `return_path_mismatch` | 15 | Return-Path domain differs from From domain when authentication fails/is absent or the display name impersonates a brand |
| `return_path_mismatch_authenticated` | 3 | Return-Path domain differs from From domain but DKIM passes for the From domain, or SPF+DMARC pass for a legitimate bulk sender |
| `display_name_spoofing` | 25 | Display name contains an email from another domain |
| `display_name_spoofing_domain` | 15 | Display name mentions another domain |
| `dangerous_attachment_type` | 35 | Executable/macro-enabled attachment extension |
| `double_extension_attachment` | 35 | Disguised double extension |
| `archive_attachment` | 12 | Archive attachment |
| `credential_form_in_body` | 35 | HTML password input in body |
| `link_text_mismatch` | 25 | Displayed link text names a different domain than href |
| `ip_literal_url` | 20 | Raw IPv4 address in URL |
| `punycode_url` | 20 | Punycode URL host |
| `url_shortener` | 12 | URL shortener domain |
| `suspicious_tld` | 12 | Suspicious TLD |
| `credential_keywords_in_url` | 8 | Credential keyword in URL path |
| `insecure_http_url` | 5 | Plain HTTP URL |
| `excessive_subdomains` | 10 | Three or more subdomain labels |
| `social_engineering_language` | 10 | One or two urgency phrases matched |
| `social_engineering_language_multiple` | 15 | Three or more urgency phrases matched |

Enrichment weights are reported per enrichment item as `points`/`weight` and combined with
the heuristic score for the guardrail floor:

| Enrichment weight key | Default | Behavior |
| --- | ---: | --- |
| `urlhaus_exact_match` | 60 | Exact URL or payload-hash match; hard evidence forcing `MALICIOUS` |
| `urlhaus_host_match` | 10 | Host-only match; score only (suppressed for allowlisted/reserved hosts) |
| `virustotal_malicious_engines` | 60 | Malicious detections at or above `min_malicious_engines`; hard evidence forcing `MALICIOUS` |
| `virustotal_low_detections` | 5 | Below malicious minimum but combined malicious+suspicious at or above `min_suspicious_engines`; score only |

Results below both minimums are not assigned a weight: they add `0` points and carry the note
`low-confidence detection, ignored`.

Allowlisted/reserved host-level enrichment results keep their diagnostic row but add `0`
points and are marked `allowlisted: true` with an `allowlisted domain` note.
`email_delivery_domains` host- and domain-level results likewise add `0` points and carry an
`email delivery infrastructure` note. Exact URL URLhaus matches are not suppressed by either
host category.

### Verdict margin and LLM escalation

The deterministic verdict uses an evidence margin rather than the raw score alone. A
`SUSPICIOUS` verdict requires either a high-severity finding, or a medium-severity finding plus
another independent positive signal (a second positive finding or positive enrichment score).
Stacked low-severity findings and weak enrichment alone never reach `SUSPICIOUS` on points.
Hard threat-intelligence evidence still forces `MALICIOUS`.

When an LLM returns a higher verdict than the deterministic verdict, the escalation is accepted
only if the LLM cites a high-severity finding, the prompt-injection finding, or two or more
distinct medium-severity findings. Otherwise the deterministic verdict is kept and the LLM's
concern is recorded as `llm_note` with `llm_escalated: false`. Accepted LLM escalations set
`llm_escalated: true` in the report and evaluation output; `guardrail_override` remains reserved
for deterministic floor raises.

## Examples

### Add company domains to the allowlist

Create `./my-config/company.yaml`:

```yaml
# Replace these placeholders with your organization's real domains.
allowlist_domains:
  - your-company.com
  - your-company.co.uk
  - subsidiary.example

# Optional: add your organization as a protected brand
brands:
  - name: YourCompany
    keywords: [yourcompany, your company]
    domains: [your-company.com, your-company.co.uk]

# Optional: suppress false positives from your email security gateway/tracking links
trusted_email_service_domains:
  - mail-gateway.your-company.com
tracking_domains:
  - links.your-company.com
```

Run with `phishing-triage email.eml --config-dir ./my-config`.

### Tune scoring and thresholds for your team

```yaml
# ./my-config/scoring.yaml
thresholds:
  suspicious: 25
  malicious: 75

weights:
  lookalike_domain: 45
  social_engineering_language: 8
  social_engineering_language_multiple: 12
```

All other weights remain at their bundled defaults. The new thresholds and enrichment weights
affect the guardrail, fallback verdict, and `--explain` output.

### Add urgency or credential wording

```yaml
# ./my-config/keywords.yaml
urgency_phrases:
  - account will be locked today
  - confirm within one hour

credential_keywords:
  - passcode
  - one-time code

injection_patterns:
  - '\boverride\s+the\s+verdict\b'
```

### Explain a verdict

`--explain` prints the heuristic score, the SUSPICIOUS/MALICIOUS thresholds, the threshold
that was crossed, and each heuristic and enrichment finding with its points/weight (all output
remains defanged):

```bash
phishing-triage samples/sample_phishing.eml --explain --no-enrich --no-llm
```

Example excerpt with default thresholds:

```text
Final verdict: MALICIOUS
Heuristic verdict: MALICIOUS
Heuristic score: 370
Thresholds: SUSPICIOUS >= 20, MALICIOUS >= 60
Threshold crossed: MALICIOUS (heuristic score 370 >= 60)
Findings:
  H1 dmarc_fail: +30 points (high) - DMARC authentication failed (dmarc=fail). [threshold crossed: MALICIOUS threshold (60)]
  ...
```

For a `LIKELY_SAFE` result, the threshold line reports
`Threshold crossed: none (heuristic score ... < SUSPICIOUS threshold 20; MALICIOUS threshold is 60)`.
If a guardrail, LLM, or threat intelligence raises the final verdict above the heuristic
verdict, `--explain` also prints the guardrail override reason and notes the difference.

Note: `load_brand_config(path)` also still accepts a legacy single JSON/YAML brand file for
backwards compatibility; new configuration should use YAML files in a config directory as
documented above.
