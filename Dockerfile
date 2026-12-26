# Multi-stage build supporting linux/arm64 (Oracle Cloud Ampere) and linux/amd64
FROM node:22-slim AS frontend-builder
WORKDIR /build
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    SERVE_FRONTEND=true

WORKDIR /app

COPY requirements.txt ./
# INSTALL_CAMOUFOX=true additionally installs the Camoufox stealth browser
# (Firefox-based, large download). Default off: stealth mode then falls back
# to Playwright Chromium with reduced-automation flags (also on ARM64).
ARG INSTALL_CAMOUFOX=false
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 \
    && pip install --no-cache-dir -r requirements.txt \
    && if [ "$INSTALL_CAMOUFOX" = "true" ]; then pip install --no-cache-dir camoufox && camoufox fetch; fi \
    && playwright install --with-deps chromium \
    && pip uninstall -y pytest pytest-asyncio \
    && rm -rf /var/lib/apt/lists/*

COPY app/ ./app/
COPY scripts/ ./scripts/
COPY data/rules/ ./data/rules/
COPY --from=frontend-builder /build/dist ./frontend/dist

ARG APP_UID=1000
ARG APP_GID=1000
RUN groupadd -g ${APP_GID} techscan \
    && useradd -m -u ${APP_UID} -g ${APP_GID} techscan \
    && mkdir -p /app/data/screenshots /app/data/rules/community /app/data/rules/custom \
    && chown -R ${APP_UID}:${APP_GID} /app /ms-playwright

USER techscan
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health').read()" || exit 1

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
