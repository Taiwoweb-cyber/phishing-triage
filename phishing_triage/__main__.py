"""Allow running as `python -m phishing_triage`."""

from .cli import main

raise SystemExit(main())
