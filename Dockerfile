# ECB compact-tracking expansion service — stdlib-only Python 3.11.
# No pip dependencies, so the image builds offline-friendly from python:3.11-slim.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/srv \
    HOST=0.0.0.0 \
    PORTS=8080,8000 \
    DATA_DIR=/data \
    SAMPLES_DIR=/srv/samples \
    WORKER_COUNT=3 \
    HOTFIX_STAGING_CAP_BYTES=33554432 \
    LEGACY_STALL_THRESHOLD_BYTES=2000000 \
    STALL_TICK_SECONDS=0.2 \
    STALL_GROW_BYTES=65536

WORKDIR /srv

# Run as an unprivileged user; the named volume is initialised with the
# /data ownership from the image on first `docker compose up`.
RUN groupadd -r ecb && useradd -r -g ecb -u 10001 -d /srv ecb \
    && mkdir -p /data/results /data/packets /data/logs \
    && chown -R ecb:ecb /data /srv

COPY --chown=ecb:ecb app ./app
COPY --chown=ecb:ecb samples ./samples
COPY --chown=ecb:ecb README.md ./README.md
COPY --chown=ecb:ecb run.sh ./run.sh
RUN chmod +x ./run.sh

USER ecb

# Primary API port 8080; 8000 is a second alias for environments that probe it.
EXPOSE 8080 8000

HEALTHCHECK --interval=3s --timeout=3s --start-period=10s --retries=20 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=2)" || exit 1

# The main process spawns WORKER_COUNT resident `python -m app.worker` children
# and never restarts them across hotfix toggles.
CMD ["python", "-m", "app"]
