## Summary

Describe what changed and why.

## Type of change

- [ ] Bug fix
- [ ] New heuristic or detection improvement
- [ ] Documentation / packaging / CI
- [ ] Refactor or internal cleanup

## Testing

- [ ] `ruff check .` passes
- [ ] `pytest -q` passes
- [ ] New or changed behavior has automated tests (offline, no real network calls)

## Safety checklist

- [ ] No real emails, personal data, private samples, or credentials are included in the change
- [ ] No API keys or `.env` contents are committed or logged
- [ ] Tests use synthetic fixtures/mocks and make no real network calls
- [ ] Human-readable and JSON output remains defanged (`hxxps://`, `example[.]com`, etc.)
- [ ] Documentation is updated for user-visible changes

## Notes

Add screenshots (with personal data redacted), deployment notes, or follow-up work here.
