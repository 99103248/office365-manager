# Stage 1: Build React + TypeScript Frontend
FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder

WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci --no-fund && npm audit --omit=dev --audit-level=high
COPY frontend/ ./
RUN npm run build

# Stage 2: FastAPI Runtime Image (Non-Root Hardened)
FROM python:3.11-slim

WORKDIR /app

# Create unprivileged runtime user
RUN groupadd -g 10001 o365 && \
    useradd -u 10001 -g o365 -m -s /usr/sbin/nologin o365

# Install runtime dependencies
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy backend application & compiled frontend static bundle
COPY --chown=o365:o365 backend/app ./app
RUN test -s app/data/sku_product_mapping.json
COPY --chown=o365:o365 --from=frontend-builder /frontend/dist ./static

ENV PORT=5000 \
    DATA_DIR=/data \
    TZ=Asia/Shanghai \
    FORWARDED_ALLOW_IPS=127.0.0.1 \
    PYTHONUNBUFFERED=1

RUN mkdir -p /data/tasks && chown -R o365:o365 /data /app

VOLUME ["/data"]
EXPOSE 5000

USER o365:o365

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"5000\")}/api/health', timeout=4)" || exit 1

# Single-worker uvicorn keeps in-process TaskEngine & token cache consistent without shell interpolation
CMD ["python", "-c", "import os, uvicorn; uvicorn.run('app.main:app', host='0.0.0.0', port=int(os.environ.get('PORT', '5000')), proxy_headers=True, forwarded_allow_ips=os.environ.get('FORWARDED_ALLOW_IPS', '127.0.0.1'))"]
