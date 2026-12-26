# Inkluse vault image.
# Multi-stage: build (dependencies into a virtual environment) -> prod (source and
# config on top, non-root). Build from the repository root:
#   docker build -f docker/Dockerfile -t inkluse-vault .

# =============================================================================
# Base: the Python runtime
# =============================================================================
FROM python:3.15-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:$PATH

# =============================================================================
# Build: resolve and install the dependencies pyproject.toml names
# =============================================================================
FROM base AS build

COPY --from=ghcr.io/astral-sh/uv:0.11.33 /uv /usr/local/bin/uv

WORKDIR /build
COPY server/pyproject.toml ./
RUN uv venv /opt/venv \
    && uv pip compile pyproject.toml -o requirements.txt \
    && uv pip install --python /opt/venv/bin/python --no-cache -r requirements.txt

# The notices of exactly what was installed; the build fails on a package without a licence.
COPY scripts/python_notices.py ./
RUN /opt/venv/bin/python python_notices.py > THIRD-PARTY-NOTICES.txt

# =============================================================================
# Prod: source and default config baked in, run as an unprivileged user
# =============================================================================
FROM base AS prod

RUN useradd --uid 1000 --user-group --no-create-home --shell /usr/sbin/nologin vault \
    && mkdir -p /data/blobs /app/config-custom \
    && chown vault:vault /data/blobs

COPY --from=build /opt/venv /opt/venv

# The vault finds config/vault.yaml relative to its source (server/src/...), so the
# repository layout is kept: /app/config, /app/config-custom, /app/server/src.
WORKDIR /app
COPY LICENSE ./
COPY --from=build /build/THIRD-PARTY-NOTICES.txt ./
COPY config/ ./config/
COPY server/src/ ./server/src/
RUN python -m compileall -q /app/server/src
ENV PYTHONPATH=/app/server/src

USER vault
EXPOSE 8080
VOLUME ["/data/blobs"]

HEALTHCHECK --interval=30s --timeout=5s --retries=3 --start-period=30s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=4)"]

# Applies pending migrations, then serves.
ENTRYPOINT ["python", "-m", "inkluse_vault"]
