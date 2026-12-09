# Anki MCP Service Dockerfile
# Single headless multi-user service: MCP endpoint, token portal, and admin UI
# on one port. Collections are served in-process via the official `anki` wheel.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

LABEL maintainer="Antigravity"
LABEL org.opencontainers.image.title="Anki MCP Service"
LABEL org.opencontainers.image.description="Headless multi-user Anki MCP server (per-user collections, token portal, AnkiWeb sync)"

WORKDIR /app

# Install tzdata so the documented TZ env var works for non-UTC zones
# (created-at timestamps, log times). Upgrade OS packages to pick up security
# patches (e.g. zlib1g). Healthchecks use Python's stdlib urllib instead of curl.
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends tzdata && \
    rm -rf /var/lib/apt/lists/*

# Install hash-verified python dependencies
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

# Create the application user and the data directory (0700: it holds users.json
# with password hashes, MCP tokens, and AnkiWeb credentials at rest).
RUN useradd -m -u 1000 anki && \
    mkdir -p /data && \
    chown -R anki:anki /data && \
    chmod 700 /data

# Copy source code
COPY src /app/src

USER anki

EXPOSE 8000

VOLUME /data

# The service boots in seconds (no GUI to start); /health returns 503 when the
# users store is unreadable or the data dir is not writable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)" || exit 1

CMD ["python", "-m", "src.main"]
