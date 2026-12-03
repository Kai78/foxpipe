# syntax=docker/dockerfile:1

# Stage 1: Build Tailwind CSS bundle and install gitlab-ci-local CLI
FROM node:20-bookworm-slim AS frontend-builder

WORKDIR /build

COPY package.json vite.config.ts index.html ./
COPY src ./src
COPY app/templates ./app/templates
COPY app/static ./app/static

RUN npm install --no-audit --no-fund && \
    npm run build && \
    mkdir -p /opt/gitlab-ci-local && \
    npm install --prefix /opt/gitlab-ci-local --no-audit --no-fund gitlab-ci-local@4.76.1


# Stage 2: Python 3.11 runtime for foxpipe
FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHON_HOST=0.0.0.0 \
    PYTHON_PORT=8090 \
    FORWARDED_ALLOW_IPS=* \
    PATH="/opt/gitlab-ci-local/node_modules/.bin:${PATH}"

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      bash \
      ca-certificates \
      curl \
      git \
      gosu \
      libstdc++6 \
      openssh-client \
      rsync && \
    rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 1000 foxpipe && \
    useradd --system --uid 1000 --gid foxpipe --home-dir /home/foxpipe --create-home --shell /bin/bash foxpipe

COPY --from=frontend-builder /usr/local/bin/node /usr/local/bin/node
COPY --from=frontend-builder /opt/gitlab-ci-local /opt/gitlab-ci-local

COPY requirements.txt /app/requirements.txt
RUN python -m pip install --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY app /app/app
COPY run.py config.example.yaml pyproject.toml README.md LICENSE /app/
COPY --from=frontend-builder /build/app/static/css/styles.css /app/app/static/css/styles.css
COPY deploy/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN chmod +x /usr/local/bin/docker-entrypoint.sh && \
    mkdir -p /app/data /app/logs /app/keys /app/config /app/app/static/branding /tmp/gitlab_pipeline_workspaces && \
    chown -R foxpipe:foxpipe /app /tmp/gitlab_pipeline_workspaces

EXPOSE 8090

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8090/api/health || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["python", "run.py"]
