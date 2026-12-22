FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_SYSTEM_PYTHON=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_CACHE_DIR=/cache/uv \
    NPM_CONFIG_CACHE=/cache/npm

# Install Node.js (for npx stdio MCP servers), git (for uvx --from git+... servers), and uv/uvx
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git nodejs npm \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.7 /uv /uvx /usr/local/bin/

WORKDIR /app

COPY pyproject.toml ./
COPY src/ ./src/

RUN uv pip install --system .

# Hardened non-root runtime user and writable package caches
RUN groupadd --gid 1000 appuser \
    && useradd --uid 1000 --gid 1000 --shell /usr/sbin/nologin --create-home appuser \
    && mkdir -p /cache/uv /cache/npm /data \
    && chown -R appuser:appuser /app /cache /data

USER appuser

EXPOSE 8300

CMD ["uvicorn", "botler_bridge.app:app", "--host", "0.0.0.0", "--port", "8300"]
