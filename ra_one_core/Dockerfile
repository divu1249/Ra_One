FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    RA_ONE_VERSION=5.4 \
    HOME=/app/data \
    XDG_CACHE_HOME=/app/data/.cache \
    CHROMA_CACHE_DIR=/app/data/.cache/chroma

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl tini \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10100 raoneipc \
    && groupadd --gid 10001 raone \
    && useradd --uid 10001 --gid 10001 --groups raoneipc --home-dir /app/data --no-create-home --shell /usr/sbin/nologin raone \
    && groupadd --gid 10002 supervisor \
    && useradd --uid 10002 --gid 10002 --groups raoneipc --home-dir /var/lib/raone/supervisor --no-create-home --shell /usr/sbin/nologin supervisor

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=raone:raone . .

RUN mkdir -p \
        /app/.raone_snapshots \
        /app/.raone_releases \
        /app/data/.cache/chroma \
        /app/tools/learned \
        /app/strategies \
        /app/prompts \
        /var/lib/raone/supervisor \
        /var/lib/raone/releases \
        /var/lib/raone/candidates \
        /etc/raone/supervisor \
        /run/raone \
    && cp /app/supervisor/promotion_policy.default.json /etc/raone/supervisor/promotion_policy.json \
    && chown -R raone:raone /app/.raone_snapshots /app/.raone_releases /app/data /app/tools /app/strategies /app/prompts \
    && chown 10002:10002 /var/lib/raone/supervisor /var/lib/raone/releases /etc/raone/supervisor /etc/raone/supervisor/promotion_policy.json \
    && chmod 0700 /var/lib/raone/supervisor /etc/raone/supervisor \
    && chmod 0600 /etc/raone/supervisor/promotion_policy.json \
    && chmod 0755 /var/lib/raone/releases \
    && chown 10001:10100 /var/lib/raone/candidates \
    && chmod 2750 /var/lib/raone/candidates \
    && chown 10002:10100 /run/raone \
    && chmod 2770 /run/raone

USER raone

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8000/health || exit 1

ENTRYPOINT ["/usr/bin/tini", "-s", "--"]
CMD ["python", "main.py"]