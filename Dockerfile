FROM node:22-slim AS frontend
WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
# Security fixes released since the base image was built (Trivy blocks merging without them).
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.12.18 /uv /usr/local/bin/uv
WORKDIR /app/backend
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY backend/ ./
RUN uv sync --frozen --no-dev
COPY deploy/aws/database/rds-ca.pem /etc/ssl/rds-ca.pem
COPY --from=frontend /app/frontend/dist /app/frontend/dist
ENV RISK_RUNNER_DATABASE_URL=sqlite:////data/risk_runner.db \
    RISK_RUNNER_DB_CA_FILE=/etc/ssl/rds-ca.pem \
    RISK_RUNNER_HOST=0.0.0.0
# The app doesn't run as root. Only /data (SQLite) is writable.
RUN useradd --system --uid 10001 --no-create-home app && mkdir /data && chown app /data && chmod 644 /etc/ssl/rds-ca.pem
USER app
VOLUME /data
EXPOSE 8000
CMD ["/app/backend/.venv/bin/risk-runner"]
