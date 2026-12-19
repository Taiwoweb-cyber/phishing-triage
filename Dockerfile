FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system app \
    && useradd --system --gid app --create-home app

COPY pyproject.toml README.md LICENSE ./
COPY phishing_triage ./phishing_triage

RUN pip install --no-cache-dir . \
    && mkdir -p /app/phishing-triage-data \
    && chown -R app:app /app

# The image runs as the unprivileged `app` user.
# `serve` binds 127.0.0.1 by default. Do not expose its plain-HTTP port beyond
# localhost without a TLS-terminating reverse proxy, firewall rules, and
# additional authentication; binding elsewhere requires an explicit --host.
USER app

ENTRYPOINT ["phishing-triage"]
CMD ["--help"]
