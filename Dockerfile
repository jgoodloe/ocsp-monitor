# OCSP Monitor — single container (API + UI + scheduler in one process group)
FROM python:3.15-slim

# OpenSSL libs are present in the base image; the app uses the `cryptography`
# Python library for OCSP, so no openssl CLI is required.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DATA_DIR=/data \
    PORT=8080

WORKDIR /app

# curl is for the container HEALTHCHECK; setpriv (from util-linux, already in
# the base image — installed explicitly here so it is guaranteed present) is
# used by the entrypoint to drop privileges. The final line fails the build
# loudly if setpriv is somehow unavailable.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && setpriv --help >/dev/null 2>&1

# Fixed, documented application identity (uid:gid 10001:10001). The container
# still STARTS as root so the entrypoint can migrate /data ownership, then
# drops to this unprivileged user. The group must exist for setpriv
# --init-groups, so create both explicitly.
RUN groupadd --system --gid 10001 ocspmon \
    && useradd --system --uid 10001 --gid 10001 --home-dir /home/ocspmon \
         --shell /usr/sbin/nologin ocspmon \
    && mkdir -p /home/ocspmon && chown ocspmon:ocspmon /home/ocspmon

# gunicorn 27's control server — and any library that writes under $HOME (caches,
# dotfiles) — needs a HOME the unprivileged app user can write. Without this,
# HOME stays /root (the base-image default), which uid 10001 cannot write after
# the privilege drop, producing "[Errno 13] Permission denied: '/root/.gunicorn'"
# on every boot. setpriv passes the environment through, so this HOME survives
# the drop to the running gunicorn process.
ENV HOME=/home/ocspmon

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ ./app/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Persistent SQLite data lives here. Own it by the app user for fresh installs;
# existing (root-owned) volumes are migrated at runtime by the entrypoint.
RUN mkdir -p /data && chown ocspmon:ocspmon /data
VOLUME ["/data"]

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD curl -fsS "http://localhost:${PORT}${URL_PREFIX:-}/api/status" || exit 1

# The entrypoint migrates /data ownership (if needed) and drops from root to
# the unprivileged ocspmon user before exec-ing the command below.
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]

# Single gunicorn worker so the in-process scheduler runs exactly once.
# The work is I/O-bound (network OCSP calls), so threads give plenty of
# concurrency for a handful of responders + the web UI.
CMD ["sh", "-c", "gunicorn --chdir app --workers 1 --threads 8 --timeout 120 --bind 0.0.0.0:${PORT} app:app"]
