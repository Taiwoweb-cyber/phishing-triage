# Local HTTP Service and n8n Integration

The `phishing-triage serve` command runs an optional local HTTP service that triages an
uploaded `.eml` and returns the same defanged JSON report as the CLI. It reuses the existing
triage pipeline unchanged (parsing, heuristics, enrichment, LLM reasoning, and the guardrail).
Like the rest of the tool, it never fetches URLs found in email, never opens or executes
attachments, and treats all email content as untrusted data.

## Starting the service

The service reads its API token from the `SERVICE_TOKEN` environment variable and refuses to
start if it is unset or empty. Generate a random token and keep it out of source control:

```bash
export SERVICE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

# Fully local/offline: no threat-intelligence APIs and no LLM calls.
phishing-triage serve --no-enrich --no-llm

# Or use the configured pipeline (API keys / LLM_PROVIDER from the environment as usual).
phishing-triage serve
```

Defaults and options:

- Bind address: `127.0.0.1:8000` by default (`--port` / `SERVICE_PORT`). Binding elsewhere
  requires an explicit `--host` flag and prints a warning; `SERVICE_HOST` is ignored.
- Upload size limit: `5 MiB` (`--max-upload-bytes` / `SERVICE_MAX_UPLOAD_BYTES`).
- Request timeout: `30 seconds` (`--request-timeout` / `SERVICE_REQUEST_TIMEOUT`). The timeout
  covers reading the request body and running the triage pipeline.
- Existing data options apply: `--output-dir`, `--db`, `--audit-log`, `--config-dir`,
  `--llm-provider`, and `--redact-body`.

The service requires the token in the `Authorization` header on `POST /triage`:

```http
Authorization: Bearer <SERVICE_TOKEN>
```

Any request without a valid header receives `401 Unauthorized`. The token is never logged or
included in reports. The service also does not log email bodies or request headers; only the
defanged triage report and the normal audit log entries (which redact configured API keys) are
produced.

Keep the bind address on loopback. Exposing the service port beyond localhost requires a
TLS-terminating reverse proxy with firewall rules and your own authentication/rate-limiting
layer; do not publish the plain-HTTP service directly to untrusted networks.

## API

### `POST /triage`

Accepts the raw `.eml` in one of these formats:

1. **Multipart upload** (`Content-Type: multipart/form-data`) with a file field named `file`
   (also accepts `email`, `eml`, `upload`, `message`, or a part with a filename).

   ```bash
   curl -sS \
     -H "Authorization: Bearer $SERVICE_TOKEN" \
     -F "file=@samples/sample_phishing.eml;filename=sample.eml" \
     http://127.0.0.1:8000/triage
   ```

2. **Base64 JSON** (`Content-Type: application/json`):

   ```json
   {
     "email_base64": "<base64-encoded raw .eml bytes>",
     "filename": "message.eml"
   }
   ```

   `filename` is optional and informational; the service always writes the bytes to a
   temporary `upload.eml` file for parsing and removes it after the request.

3. **Raw message** (`Content-Type: message/rfc822` or `application/eml`): request body is the
   raw `.eml` bytes.

Responses are JSON. On success the HTTP status is `200` and the body is the fully defanged
report returned by the pipeline (including `verdict`, `confidence`, `guardrail_override`,
`injection_detected`, `heuristic_score`, `heuristic_findings`, `iocs`, `enrichments`, etc.).

Error responses have the shape `{"error": "..."}` and never include email content or the token:

| Status | Meaning |
| ---: | --- |
| `400 Bad Request` | Empty, malformed, or incomplete upload/JSON/base64 content. |
| `401 Unauthorized` | Missing or invalid `Authorization` header. |
| `404 Not Found` | Unknown route. |
| `405 Method Not Allowed` | Route exists but method is not `POST`. |
| `411 Length Required` | Missing `Content-Length` and not chunked. |
| `413 Content Too Large` | Request or decoded `.eml` exceeds the upload limit. |
| `415 Unsupported Media Type` | Content-Type is not multipart, JSON, or raw RFC 822. |
| `408 Request Timeout` | Client did not finish sending within the timeout. |
| `504 Gateway Timeout` | Triage pipeline did not finish within the request timeout. |
| `500 Internal Server Error` | Unexpected triage error (generic message only). |

## Example n8n workflow

The workflow below watches a mailbox, extracts the raw `.eml`, posts it to the local service,
and alerts on `SUSPICIOUS` or `MALICIOUS`. The HTTP Request node should use an n8n **Header
Auth** credential whose name is `Authorization` and value is `Bearer <SERVICE_TOKEN>`; do not
paste the token directly into node parameters or commit it to exported workflow JSON.

```mermaid
flowchart LR
    A[Email Trigger IMAP<br/>or Gmail Trigger] --> B[Code node<br/>base64 encode raw .eml]
    B --> C[HTTP Request<br/>POST http://127.0.0.1:8000/triage<br/>Header Auth: Bearer SERVICE_TOKEN]
    C --> D{IF<br/>verdict == SUSPICIOUS<br/>or MALICIOUS?}
    D -->|true| E[Slack alert<br/>or Send Email alert]
    D -->|false| F[No Operation<br/>LIKELY_SAFE]
```

### Node-by-node setup

1. **Trigger — Email Trigger (IMAP)** (`n8n-nodes-base.emailReadImap`)
   - Configure the IMAP credential and mailbox/folder and enable downloading attachments/raw
     email as needed.
   - The trigger emits the raw message as a binary property (commonly `data`). Prefer IMAP
     when you need the original `.eml` bytes.
   - **Gmail alternative:** use **Gmail Trigger** (`n8n-nodes-base.gmailTrigger`) to detect new
     messages, then a **Gmail** node with **Get Message** and raw/format options enabled (turn
     off simplification where needed) to obtain the raw RFC 822 message as binary before the
     extraction step. Gmail triggers usually return parsed metadata, not the full `.eml`, so
     the extra Get Message node is required for true `.eml` triage.

2. **Code — Extract .eml base64** (`n8n-nodes-base.code`, language `javaScript`)
   - Takes the first item's binary property and base64-encodes the raw bytes:

   ```javascript
   const item = $input.first();
   const binary = item.binary || {};
   const key = binary.data ? 'data' : Object.keys(binary)[0];
   if (!key) {
     throw new Error('No raw email binary found on trigger item');
   }
   const buffer = await this.helpers.getBinaryDataBuffer(0, key);
   return [{
     json: {
       email_base64: buffer.toString('base64'),
       filename: binary[key].fileName || 'message.eml',
     },
   }];
   ```

   - A Set node can replace the Code node if the trigger already exposes a base64 binary
     value, for example `email_base64: {{ $binary.data.data }}`.

3. **HTTP Request — Triage** (`n8n-nodes-base.httpRequest`)
   - Method: `POST`
   - URL: `http://127.0.0.1:8000/triage`
   - Authentication: `Generic Credential Type` → `Header Auth`, using a credential with
     `Name: Authorization` and `Value: Bearer <SERVICE_TOKEN>` (stored in n8n credentials,
     not in the workflow JSON).
   - Send Body: `JSON`
   - JSON body:

     ```json
     {
       "email_base64": "={{ $json.email_base64 }}",
       "filename": "={{ $json.filename }}"
     }
     ```

     Or as a single expression:
     `={{ JSON.stringify({ email_base64: $json.email_base64, filename: $json.filename }) }}`
   - Enable response JSON parsing (default when response Content-Type is `application/json`).
   - Timeout: at least `60000` ms (the service itself enforces the request timeout and returns
     `504` if triage takes too long).
   - Keep **Never Error** disabled so `401`, `413`, `504`, and `500` stop the branch and can
     be routed to an error workflow/alert.

   If n8n runs in Docker or on another machine, `127.0.0.1` refers to the n8n container/host,
   not your workstation. Keep the service on loopback and run n8n on the same host/network
   namespace, or use a narrowly scoped private tunnel/network with TLS and firewall controls.
   Never expose the service directly to the public internet.

4. **IF — Suspicious or Malicious?** (`n8n-nodes-base.if`)
   - Condition type: String
   - Value 1: `={{ $json.verdict }}`
   - Operator: `equals`
   - Value 2: `SUSPICIOUS`
   - Add a second condition with combinator **OR**: `={{ $json.verdict }}` equals `MALICIOUS`.
   - The **true** output handles `SUSPICIOUS` and `MALICIOUS`; the **false** output handles
     `LIKELY_SAFE` (use a No Operation node).

5. **True branch — Alert** — choose one:
   - **Slack** (`n8n-nodes-base.slack`): authenticate with a Slack credential, select channel
     `#security-alerts` (placeholder), operation "Send Message", text:

     ```text
     :warning: Phishing triage verdict: *{{ $json.verdict }}*
     Case: {{ $json.case_id }} | Confidence: {{ $json.confidence }} | Score: {{ $json.heuristic_score }}
     Guardrail override: {{ $json.guardrail_override }} | Injection detected: {{ $json.injection_detected }}
     Rationale: {{ $json.rationale }}
     Findings: {{ ($json.heuristic_findings || []).slice(0, 5).map(f => `${f.id} ${f.name} (+${f.points})`).join('; ') }}
     ```

   - **Send Email** (`n8n-nodes-base.emailSend`) instead of Slack: send from your configured
     SMTP account to a placeholder analyst address such as `analyst@example.com`, subject
     `[Phishing Triage] {{ $json.verdict }} (case {{ $json.case_id }})`, with the same body.
   - Only send the defanged fields from the report (the service already defangs all IOCs).
     Do not add raw email bodies, attachments, or clickable indicators to alerts. Treat the
     verdict as decision support and escalate to a qualified analyst.

### Importable workflow skeleton

Adjust credentials and node versions in the n8n UI after importing. The token is referenced
only through a Header Auth credential; the Slack channel and email addresses are placeholders.

```json
{
  "name": "Phishing Triage Service Example",
  "nodes": [
    {
      "parameters": { "options": {} },
      "id": "imap-trigger",
      "name": "Email Trigger (IMAP)",
      "type": "n8n-nodes-base.emailReadImap",
      "typeVersion": 2,
      "position": [-760, 0],
      "credentials": { "imap": { "id": "REPLACE_WITH_IMAP_CREDENTIAL", "name": "IMAP Account" } }
    },
    {
      "parameters": {
        "jsCode": "const item = $input.first();\nconst binary = item.binary || {};\nconst key = binary.data ? 'data' : Object.keys(binary)[0];\nif (!key) { throw new Error('No raw email binary found on trigger item'); }\nconst buffer = await this.helpers.getBinaryDataBuffer(0, key);\nreturn [{ json: { email_base64: buffer.toString('base64'), filename: binary[key].fileName || 'message.eml' } }];"
      },
      "id": "extract-eml",
      "name": "Extract .eml base64",
      "type": "n8n-nodes-base.code",
      "typeVersion": 2,
      "position": [-520, 0]
    },
    {
      "parameters": {
        "method": "POST",
        "url": "http://127.0.0.1:8000/triage",
        "authentication": "genericCredentialType",
        "genericAuthType": "httpHeaderAuth",
        "sendBody": true,
        "specifyBody": "json",
        "jsonBody": "={{ JSON.stringify({ email_base64: $json.email_base64, filename: $json.filename }) }}",
        "options": { "timeout": 60000 }
      },
      "id": "post-triage",
      "name": "HTTP Request - Triage",
      "type": "n8n-nodes-base.httpRequest",
      "typeVersion": 4.2,
      "position": [-280, 0],
      "credentials": {
        "httpHeaderAuth": {
          "id": "REPLACE_WITH_HEADER_AUTH_CREDENTIAL",
          "name": "Phishing Triage Authorization"
        }
      }
    },
    {
      "parameters": {
        "conditions": {
          "options": { "caseSensitive": true, "leftValue": "", "typeValidation": "strict", "version": 2 },
          "conditions": [
            {
              "id": "verdict-suspicious",
              "leftValue": "={{ $json.verdict }}",
              "rightValue": "SUSPICIOUS",
              "operator": { "type": "string", "operation": "equals" }
            },
            {
              "id": "verdict-malicious",
              "leftValue": "={{ $json.verdict }}",
              "rightValue": "MALICIOUS",
              "operator": { "type": "string", "operation": "equals" }
            }
          ],
          "combinator": "or"
        }
      },
      "id": "if-verdict",
      "name": "IF Suspicious or Malicious",
      "type": "n8n-nodes-base.if",
      "typeVersion": 2,
      "position": [-40, 0]
    },
    {
      "parameters": {
        "select": "channel",
        "channelId": { "__rl": true, "value": "#security-alerts", "mode": "name" },
        "text": "=:warning: Phishing triage verdict: *{{ $json.verdict }}*\nCase: {{ $json.case_id }} | Confidence: {{ $json.confidence }} | Score: {{ $json.heuristic_score }}\nGuardrail override: {{ $json.guardrail_override }} | Injection detected: {{ $json.injection_detected }}\nRationale: {{ $json.rationale }}"
      },
      "id": "slack-alert",
      "name": "Slack Alert",
      "type": "n8n-nodes-base.slack",
      "typeVersion": 2.3,
      "position": [220, -120],
      "credentials": {
        "slackApi": { "id": "REPLACE_WITH_SLACK_CREDENTIAL", "name": "Slack Account" }
      }
    },
    {
      "parameters": {},
      "id": "likely-safe",
      "name": "Likely Safe",
      "type": "n8n-nodes-base.noOp",
      "typeVersion": 1,
      "position": [220, 140]
    }
  ],
  "connections": {
    "Email Trigger (IMAP)": {
      "main": [[{ "node": "Extract .eml base64", "type": "main", "index": 0 }]]
    },
    "Extract .eml base64": {
      "main": [[{ "node": "HTTP Request - Triage", "type": "main", "index": 0 }]]
    },
    "HTTP Request - Triage": {
      "main": [[{ "node": "IF Suspicious or Malicious", "type": "main", "index": 0 }]]
    },
    "IF Suspicious or Malicious": {
      "main": [
        [{ "node": "Slack Alert", "type": "main", "index": 0 }],
        [{ "node": "Likely Safe", "type": "main", "index": 0 }]
      ]
    }
  },
  "settings": { "executionOrder": "v1" },
  "pinData": {}
}
```

To use email alerts instead of Slack, replace the **Slack Alert** node with a **Send Email**
node (`n8n-nodes-base.emailSend`) using your SMTP credential and the same message fields.
