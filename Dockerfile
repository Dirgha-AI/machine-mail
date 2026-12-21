# syntax=docker/dockerfile:1
# Dirgha Inbox — zero-dependency image (Python stdlib only, no pip install).
# Build:  docker build -t dirgha-inbox:local .
# Run:    docker run --rm -p 127.0.0.1:8090:8090 -v inbox-data:/data dirgha-inbox:local
#
# Console login (optional): pass -e INBOX_CONSOLE_PASSWORD=change-me (or
# INBOX_CONSOLE_PASSWORD_FILE / INBOX_AUTH_KEYS) to require a password on the
# web console / signed requests on /api and /mcp. Without them the console is an
# unauthenticated local demo, so publish the port on 127.0.0.1 only.
#
# The IMAP/SMTP gateway is disabled on purpose: it accepts any non-empty login
# and speaks no TLS (docs/29), so it must not be published from a container.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# COPY is the only dependency step: there is nothing to pip install. Only the
# two runtime packages are copied (no tests, docs, scripts or .git).
COPY inbox/ /app/inbox/
COPY postboxd/ /app/postboxd/

# Unprivileged runtime user. /data is the only writable path (SQLite DB + WAL).
RUN useradd --uid 10001 --create-home inbox \
    && mkdir -p /data \
    && chown -R inbox:inbox /data

USER inbox

VOLUME ["/data"]
EXPOSE 8090

# Stdlib-only probe, so the image needs no curl/wget.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8090/healthz', timeout=4).status == 200 else 1)"]

ENTRYPOINT ["python", "-m", "inbox"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8090", "--db", "/data/inbox.db", "--no-mailgw"]
