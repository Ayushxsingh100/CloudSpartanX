# Multi-stage image for CloudSpartanX API and worker.
# Pinned by digest (python:3.12-slim).
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build
COPY requirements-api.lock ./
RUN pip install --require-hashes -r requirements-api.lock

COPY pyproject.toml README.md ./
COPY engine ./engine
COPY src ./src
RUN pip install --no-deps --no-build-isolation --no-index ./engine .

# --- Runtime stage (no compilers, no pip cache, non-root) ---
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76 AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/tmp

RUN groupadd --system --gid 10001 csx && \
    useradd --system --uid 10001 --gid csx --no-create-home --shell /usr/sbin/nologin csx

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
USER 10001:10001

EXPOSE 8000

CMD ["uvicorn", "cloudspartanx_api.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
