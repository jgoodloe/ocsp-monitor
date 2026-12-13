#!/bin/sh
# OCSP Monitor container entrypoint.
#
# The container IMAGE no longer runs the app as root. But the container still
# *starts* as root so this script can migrate the data directory's ownership
# before dropping privileges to the unprivileged application user. That makes
# the non-root switch self-migrating: an existing deployment whose /data volume
# was created root-owned by an older (root-running) image keeps working without
# any manual `chown`, and there is no crash-loop.
#
# Flow:
#   1. (as root) ensure DATA_DIR exists and is owned by the app uid:gid,
#      chown-ing it only when it isn't already (so we don't pay a recursive
#      chown on every boot);
#   2. (as root) drop privileges with setpriv and re-exec this script;
#   3. (as the app user) run a writability preflight that fails fast with a
#      clear, actionable error instead of letting SQLite emit an opaque
#      "attempt to write a readonly database" and crash-loop;
#   4. (as the app user) exec the real command (gunicorn).
set -eu

# Fixed, documented application identity. Must match the user/group created in
# the Dockerfile. Overridable only for testing; production should not change it.
APP_UID="${OCSPMON_APP_UID:-10001}"
APP_GID="${OCSPMON_APP_GID:-10001}"
DATA_DIR="${DATA_DIR:-/data}"

log() { printf '%s entrypoint: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2; }

if [ "$(id -u)" = "0" ]; then
    # --- Running as root: migrate ownership, then drop privileges. ----------
    mkdir -p "$DATA_DIR"
    current_owner="$(stat -c '%u:%g' "$DATA_DIR" 2>/dev/null || echo '')"
    if [ "$current_owner" != "${APP_UID}:${APP_GID}" ]; then
        log "migrating ownership of $DATA_DIR from '${current_owner:-unknown}' to ${APP_UID}:${APP_GID}"
        if ! chown -R "${APP_UID}:${APP_GID}" "$DATA_DIR"; then
            log "ERROR: could not change ownership of $DATA_DIR (read-only mount?)."
            log "ERROR: refusing to run as root; fix the volume ownership on the host."
            exit 1
        fi
    fi
    log "dropping privileges to uid:gid ${APP_UID}:${APP_GID}"
    exec setpriv --reuid "$APP_UID" --regid "$APP_GID" --init-groups "$0" "$@"
fi

# --- Running as the unprivileged application user from here on. -------------

# Writability preflight: catch an unwritable data dir up front with guidance,
# rather than a cryptic readonly-database error once the app is serving.
probe="${DATA_DIR}/.write-test.$$"
if ! ( : > "$probe" ) 2>/dev/null; then
    log "ERROR: $DATA_DIR is not writable by uid:gid $(id -u):$(id -g)."
    log "ERROR: the data volume is owned by another user and this container is"
    log "ERROR: not root, so it cannot self-migrate. Fix it on the host, e.g.:"
    log "ERROR:   docker run --rm -v <your-data-volume>:/data busybox \\"
    log "ERROR:     chown -R ${APP_UID}:${APP_GID} /data"
    exit 1
fi
rm -f "$probe" 2>/dev/null || true

exec "$@"
