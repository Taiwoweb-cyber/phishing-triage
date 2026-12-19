---
name: False-positive report
about: Report a legitimate email that was incorrectly flagged as phishing or suspicious
title: "[False positive] "
labels: false-positive
---

## Before submitting

- [ ] I have redacted all personal data (names, addresses, phone numbers, account IDs, URLs,
      attachment contents) from this report.
- [ ] I have not pasted real API keys, tokens, or `.env` contents.
- [ ] I have not pasted real emails, raw headers, or private sample content. I am using
      synthetic examples or minimal redacted excerpts with defanged indicators
      (`hxxps://example[.]com`, `user[@]example[.]com`).

## Summary

Describe the legitimate message and why you believe it was incorrectly classified.

## Verdict and findings

- Verdict received (MALICIOUS / SUSPICIOUS / LIKELY_SAFE):
- Confidence and heuristic score:
- Relevant finding names and points (for example `lookalike_domain`, `+35`):

## Sanitized reproduction

Provide the minimum synthetic or redacted details needed to reproduce, such as the sender
domain pattern, subject, link domain shapes, or attachment filename extension. Do not paste an
entire real email or any live tracking or redirect URLs.

## Environment

- OS / WSL2 version:
- Python version:
- Install method (pipx, pip, Docker, source):
- Mode/flags used (for example `--no-enrich --no-llm`):

## Expected behavior

What verdict or heuristic behavior would you expect, and why?
