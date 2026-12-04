# foxpipe

Self-hosted GitLab webhook receiver and local `.gitlab-ci.yml` pipeline runner with live execution logs, SSH deploy keys, secrets management, and an audit dashboard.

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688.svg)](https://fastapi.tiangolo.com/)
[![gitlab-ci-local](https://img.shields.io/npm/v/gitlab-ci-local?label=gitlab-ci-local&logo=gitlab&color=FC6D26)](https://github.com/firecow/gitlab-ci-local)
[![Coverage](https://img.shields.io/badge/coverage-100%25-brightgreen.svg)](tests/)
[![Docker](https://img.shields.io/badge/Docker-supported-2496ED.svg)](Dockerfile)
[![systemd](https://img.shields.io/badge/systemd-supported-4EAA25.svg)](https://systemd.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

![foxpipe Executions Dashboard](docs/images/dashboard.png)

## What is foxpipe?

`foxpipe` turns GitLab webhooks (`Push`, `Tag Push`, `Merge Request`, `System`) and local Git hooks into isolated, auditable local pipeline runs using [`gitlab-ci-local`](https://github.com/firecow/gitlab-ci-local). It clones repositories over SSH or local paths, resolves `.gitlab-ci.yml` (or fallback pipeline definitions), injects encrypted secrets and CI variables, streams live logs over SSE, and stores every run in SQLite, PostgreSQL, or MariaDB.

## Key Features

- **Webhook & Local Hook Ingestion** — Global (`/webhook/gitlab`) and per-repository (`/webhook/gitlab/{repo_slug}`) endpoints, plus local Git hook listeners (`/hooks/local`), constant-time token validation, and host allowlists.
- **Repository Workspaces** — Per-repository secrets, event filters, config overrides, RBAC (`viewer`, `operator`, `maintainer`, `admin`), mirror sync, manual triggers, and an interactive File & Directory Explorer.
- **Interactive Pipeline Controls** — Live SSE log streaming, downloadable logs, full reruns, and per-step actions (**Confirm**, **Cancel**, **Rerun**, **Set to OK**) with automatic upstream `needs` artifact restoration.
- **SSH & Secret Security** — Built-in Ed25519 deploy key generation, `known_hosts` management, Encrypt-then-MAC secrets storage with automatic `[MASKED]` log scrubbing, signed sessions, CSRF protection, and optional LDAP / Active Directory login.
- **Diagnostics & Analytics** — Execution metrics dashboard, Webhook Debugger with syntax-highlighted JSON payload export, rotating logfile viewer, and a built-in local webhook simulator.

## Quick Start

### Docker Compose (Recommended)

```bash
git clone https://github.com/Kai78/foxpipe.git
cd foxpipe

cat <<EOF > .env
FOXPIPE_PORT=8090
SESSION_SECRET_KEY=$(openssl rand -hex 32)
FOXPIPE_SECRETS_KEY=$(openssl rand -hex 32)
EOF

docker compose up -d --build
```

Open `http://localhost:8090` (or verify health with `curl -fsS http://127.0.0.1:8090/api/health`).

### Local Install

Requirements: **Python 3.11+**, **Node.js 20+**, **Git**, and **OpenSSH** (`ssh`, `ssh-keygen`).

```bash
git clone https://github.com/Kai78/foxpipe.git
cd foxpipe

python3.11 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

npm install
npx @tailwindcss/cli -i ./src/index.css -o ./app/static/css/styles.css --minify

cp config.example.yaml config.yaml
cp .env.example .env
mkdir -p data logs keys && chmod 700 keys

npm run dev
```

> **Tailwind CSS Note:** Always run `npx @tailwindcss/cli -i ./src/index.css -o ./app/static/css/styles.css --minify` after installing dependencies or changing templates so styling renders identically in standalone web browsers and inside Google AI Studio.

For standalone Docker, Linux `systemd` installation, persistent volumes, and Nginx reverse proxy setup, see the **[Installation & Deployment Guide](docs/installation.md)**.

## UI Preview

| Execution Detail & Step Controls | Repository Workspace & File Explorer |
| :---: | :---: |
| ![Execution Detail](docs/images/execution-detail.png) | ![Repository Workspace](docs/images/repositories.png) |
| **Visual Statistics** | **Webhook Debugger** |
| ![Visual Statistics](docs/images/statistics.png) | ![Webhook Debugger](docs/images/webhook-debugger.png) |

## Documentation

Instead of crowding one file, detailed guides live under `docs/`:

- **[Installation & Deployment](docs/installation.md)** — Requirements, local dev & Tailwind CSS CLI build, Docker Compose, standalone Docker, and Linux `systemd` setup
- **[GitLab & Pipeline Setup](docs/gitlab-setup.md)** — SSH deploy keys, registering repositories, GitLab webhooks, local Git hooks, and `.gitlab-ci.yml` / fallback pipelines
- **[Configuration & Security](docs/configuration.md)** — `config.yaml` reference, environment variables, encrypted secrets, SQLite/PostgreSQL/MariaDB storage, LDAP/RBAC, and production hardening
- **[Dashboard, Architecture & API](docs/dashboard-and-api.md)** — Full UI walkthrough, architecture overview, REST/SSE API endpoints, and project structure

## Contributing & License

Contributions are welcome — open an issue first to discuss larger architectural or security changes.

Licensed under the [MIT License](LICENSE).
