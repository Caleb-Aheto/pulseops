# syntax=docker/dockerfile:1
# =============================================================================
# PulseOps container image
#   builder: uv + Python 3.12 → resolves the locked runtime deps into /app/.venv
#   runtime: plain Python 3.12 slim + that venv, running as non-root `pulseops`
#
# Both stages are built on the same Debian release and Python minor version, so the venv's
# interpreter symlink (/usr/local/bin/python3.12) resolves in the runtime stage.
# Astral publishes its Python-based uv images on Debian trixie; bookworm is not offered.
#
# Build:  docker build -t pulseops:local .
# Run:    see compose.yaml (API needs PULSEOPS_API_TOKEN to bind 0.0.0.0)
# =============================================================================

# ---------------------------------------------------------------------------- builder
FROM ghcr.io/astral-sh/uv:0.13.14-python3.12-trixie-slim AS builder

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_NO_DEV=1

WORKDIR /app

# Layer 1: third-party dependencies only (cached until pyproject.toml / uv.lock change).
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-dev --no-install-project --no-editable

# Layer 2: the project itself, installed NON-editable so the runtime needs no source tree.
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

# ---------------------------------------------------------------------------- runtime
FROM python:3.12-slim-trixie AS runtime

ARG PULSEOPS_UID=10001
ARG PULSEOPS_GID=10001

LABEL org.opencontainers.image.title="pulseops" \
      org.opencontainers.image.description="Self-hosted service telemetry, log audit and synthetic uptime engine" \
      org.opencontainers.image.source="https://github.com/Caleb-Aheto/pulseops" \
      org.opencontainers.image.licenses="MIT"

RUN groupadd --system --gid "${PULSEOPS_GID}" pulseops \
    && useradd --system --uid "${PULSEOPS_UID}" --gid pulseops \
       --home-dir /home/pulseops --create-home --shell /usr/sbin/nologin pulseops \
    && mkdir -p /data \
    && chown pulseops:pulseops /data

# The venv stays root-owned: the app user can read and execute it but never modify it.
COPY --from=builder /app/.venv /app/.venv

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PULSEOPS_ENV=prod \
    PULSEOPS_DATABASE_URL="sqlite+aiosqlite:////data/pulseops.db"

WORKDIR /home/pulseops
USER ${PULSEOPS_UID}:${PULSEOPS_GID}

# /data holds the SQLite file in single-container mode: docker run -v pulseops-data:/data ...
EXPOSE 8000

# No ENTRYPOINT: compose runs `pulseops worker` and a shell one-liner with the same image.
# The default serves the API; it refuses to bind 0.0.0.0 unless PULSEOPS_API_TOKEN is set.
CMD ["pulseops", "serve", "--host", "0.0.0.0", "--port", "8000"]
