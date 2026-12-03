# foxpipe

[![Python 3.11](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688.svg)](https://fastapi.tiangolo.com/)
[![gitlab-ci-local](https://img.shields.io/npm/v/gitlab-ci-local?label=gitlab-ci-local&logo=gitlab&color=FC6D26)](https://github.com/firecow/gitlab-ci-local)
[![Coverage](https://img.shields.io/badge/coverage-100%25-brightgreen.svg)](tests/)
[![Docker](https://img.shields.io/badge/Docker-supported-2496ED.svg)](Dockerfile)
[![systemd](https://img.shields.io/badge/systemd-supported-4EAA25.svg)](https://systemd.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Triggering local pipelines from GitLab webhooks and local Git hooks.

`foxpipe` is a self-hosted GitLab webhook receiver and local pipeline runner. It accepts GitLab events and local Git hook notifications, clones repositories over SSH (or local paths), resolves pipeline definitions from `.gitlab-ci.yml` or fallback YAML files using `gitlab-ci-local`, executes steps asynchronously in a bounded worker pool, and keeps a full audit trail in a built-in web dashboard.

## Table of Contents

- [Features](#features)
- [Quick Start](#quick-start)
  - [Requirements](#requirements)
  - [Local development](#local-development)
- [Architecture](#architecture)
- [Configuring GitLab](#configuring-gitlab)
  - [1. Set up an SSH Deploy Key](#1-set-up-an-ssh-deploy-key)
  - [2. Register the Repository in `foxpipe`](#2-register-the-repository-in-foxpipe)
  - [3. Configure the Webhook in GitLab](#3-configure-the-webhook-in-gitlab)
  - [4. GitLab Network Notes](#4-gitlab-network-notes)
- [Configuration](#configuration)
- [Environment Variables](#environment-variables)
- [Pipeline Configuration in Target Repositories](#pipeline-configuration-in-target-repositories)
- [Dashboard](#dashboard)
- [Run with Docker](#run-with-docker)
  - [Option 1: Docker Compose (Recommended)](#option-1-docker-compose-recommended)
  - [Option 2: Standalone Docker](#option-2-standalone-docker)
- [Run as a Linux `systemd` Service](#run-as-a-linux-systemd-service)
- [Storage Backends](#storage-backends)
- [API Overview](#api-overview)
- [Project Structure](#project-structure)
- [Security Notes](#security-notes)
- [Typical Use Cases](#typical-use-cases)
- [Contributing](#contributing)
- [License](#license)

## Features

- **GitLab webhook ingestion**: Global (`/webhook/gitlab`) and per-repository (`/webhook/gitlab/{repo_slug}`) endpoints with constant-time `X-Gitlab-Token` validation, event filtering, and host allowlists
- **Local Git hook listener**: Global (`/hooks/local`) and per-repository (`/hooks/local/{repo_slug}`) endpoints with one-click hook installation for local repositories
- **Repository workspace & explorer**: Manage multiple repositories with dedicated secrets, event filters, config overrides, per-repository RBAC (`viewer`, `operator`, `maintainer`, `admin`), mirror sync, manual runs, and an interactive File & Directory Explorer
- **SSH-authenticated cloning**: Built-in Ed25519 deploy key generation, `known_hosts` support, configurable `StrictHostKeyChecking`, and shallow clone depth
- **Pipeline execution (`gitlab-ci-local`)**: Discovers `.gitlab-ci.yml` (plus `.pipeline.yml`, `.gitlab-pipeline.yml`, `pipeline.yml`, monorepo subdirectories, and fallback `default_scripts`) and runs steps with `shell`, `auto`, or `docker` executor modes
- **Secrets & custom variables**: Global and repository-scoped encrypted secrets (Encrypt-then-MAC) and custom environment variables, automatically masked in logs, UI views, and API responses
- **Interactive step & execution controls**: Live SSE log streaming, downloadable logs, full reruns, and per-step operator actions (**Confirm**, **Cancel**, **Rerun**, **Set to OK**)
- **Dashboard & debugging**: Execution history, statistics view, webhook payload debugger with JSON export, rotating logfile viewer, custom branding, and a built-in local webhook simulator
- **Authentication & RBAC**: Local user management with first-run admin setup, signed sessions, CSRF protection, and optional LDAP / Active Directory authentication (`direct_bind` or `search_bind`)
- **Multiple database backends**: SQLite (with WAL mode), PostgreSQL, and MariaDB / MySQL audit storage
- **Monitoring & deployment**: `GET /api/health` endpoint, Docker / Docker Compose setup, and Linux `systemd` installer included

## Quick Start

### Requirements

- Python 3.11+
- Node.js 20+ & npm (for Tailwind CSS build, `gitlab-ci-local`, and optional `npm run dev` proxy)
- Git
- OpenSSH client (`ssh`, `ssh-keygen`)
- `rsync` (optional on host; container includes `rsync` and app falls back to a built-in Python shim)
- Linux or another Unix-like environment with `/bin/bash`

### Local development

```bash
git clone https://github.com/Kai78/foxpipe.git
cd foxpipe

python3.11 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

npm install

cp config.example.yaml config.yaml
cp .env.example .env

mkdir -p data logs keys
chmod 700 keys

npm run dev
```

`npm run dev` starts the Node.js/Express bootstrap layer (`server.ts`), builds the Tailwind CSS bundle (`app/static/css/styles.css`) automatically if missing or outdated, launches the Python 3.11 FastAPI backend (`run.py`), waits for `/api/health`, and proxies requests on port `3000`. If you start `python run.py` directly without `npm run dev`, run `npm run build` once first so `app/static/css/styles.css` is generated. In Docker and `systemd` deployments, the compiled Tailwind CSS bundle (`app/static/css/styles.css`) is served directly by FastAPI via `run.py` without the Node.js proxy layer.

## Architecture

```text
GitLab Webhook / Local Git Hook
              |
              v
+-----------------------------+
| foxpipe Receiver & Auth     |
| (X-Gitlab-Token + filters)  |
+-----------------------------+
              |
              v
+-----------------------------+
| SSH / Local Git Clone       |
| + changed-files inspection  |
+-----------------------------+
              |
              v
+-----------------------------+
| Resolve Pipeline YAML       |
| (.gitlab-ci.yml / fallbacks)|
+-----------------------------+
              |
              v
+-----------------------------+
| Bounded Worker Pool         |
| (gitlab-ci-local + secrets) |
+-----------------------------+
              |
              v
+-----------------------------+
| SQL Audit Store + Live SSE  |
| + Web Dashboard / JSON API  |
+-----------------------------+
```

## Configuring GitLab

Follow these steps to connect a GitLab project (GitLab.com or self-hosted GitLab) to `foxpipe`.

### 1. Set up an SSH Deploy Key

1. Open `foxpipe` and navigate to **Configuration -> SSH & Git**.
2. Click **Generate Ed25519 SSH Key** (or place an existing key at the configured `ssh.private_key_path`, default `keys/id_ed25519`) and copy the displayed public key.
3. In GitLab, open your target repository and go to **Settings -> Repository -> Deploy keys** (or add the key to a dedicated machine user under **User Settings -> SSH Keys** if you want access across multiple projects).
4. Paste the public key, give it a title such as `foxpipe-runner`, and save it (read-only access is enough for cloning).
5. Verify `ssh.strict_host_key_checking` in `foxpipe`:
   - `accept-new` (default): automatically trusts and records the GitLab host key in `keys/known_hosts` on the first clone.
   - `yes`: requires the GitLab host key to already exist in `keys/known_hosts` (recommended for strict production environments).

### 2. Register the Repository in `foxpipe`

While the global `/webhook/gitlab` endpoint works out of the box, registering each project in **Repositories** unlocks a dedicated webhook slug, per-repository secret, event filter, file explorer, custom variables/secrets, and user permissions:

1. Open **Repositories** in `foxpipe` and click **Register Repository**.
2. Fill in:
   - **Repository Name**: Display name for the project.
   - **Slug (webhook path)**: URL-safe identifier used for `/webhook/gitlab/{repo_slug}` (auto-generated from the name if omitted).
   - **Git Repository URL**: The repository SSH URL from GitLab (for example, `git@gitlab.example.com:group/my-service.git`).
   - **Default Branch**: Usually `main` or `master`.
   - **Webhook Secret Token**: A dedicated shared secret for this repository (recommended).
3. After registering, `foxpipe` opens the repository workspace with direct links in the banner and sidebar to **Configure Webhook** (`/repositories/{id}?tab=webhooks`), **Configure Repo SSH Keys** (`/repositories/{id}?tab=config#ssh-overrides`), and **Global SSH Deploy Key** (`/config?section=ssh`).
4. In the **Webhooks & Debugger** tab, configure:
   - **Allowed GitLab Events** via the dropdown (`Push Hook`, `Tag Push Hook`, `Merge Request Hook`, `System Hook`).
   - **Allowed Git Hosts Override** (for example, `gitlab.example.com`).
   - **Listener Mode** (HTTP webhooks, local Git hooks, or both).

### 3. Configure the Webhook in GitLab

1. In your GitLab project, go to **Settings -> Webhooks** (or **Admin Area -> System Hooks** for instance-wide events) and click **Add new webhook**.
2. Enter the **URL** pointing to your `foxpipe` instance:
   - **Per-repository endpoint (recommended)**:
     ```text
     https://foxpipe.example.com/webhook/gitlab/<repo_slug>
     ```
   - **Global endpoint**:
     ```text
     https://foxpipe.example.com/webhook/gitlab
     ```
   *(Both routes also work under the `/api/webhook/gitlab` prefix.)*
3. Enter the **Secret token** matching either the repository's webhook secret (for `/webhook/gitlab/<repo_slug>`) or the global `webhook.secret_token` / `GITLAB_WEBHOOK_SECRET` (for `/webhook/gitlab`).
4. Under **Trigger**, select the events to forward (such as **Push events**, **Tag push events**, and **Merge request events**) matching your allowed events in `foxpipe`.
5. Keep **Enable SSL verification** checked when using a valid HTTPS certificate on your reverse proxy.
6. Save the webhook, click **Test -> Push events** in GitLab, and verify the incoming request and pipeline run in `foxpipe`'s **Executions** view or **Webhook Debugger** (`/webhooks/debugger`).

### 4. GitLab Network Notes

- If your self-hosted GitLab and `foxpipe` run on the same internal network, ensure GitLab allows outbound webhook requests to local/private addresses under **Admin Area -> Settings -> Network -> Outbound requests**.
- Set `webhook.allowed_repo_hosts` in `foxpipe` (for example, `["gitlab.example.com"]`) so only repositories from trusted GitLab instances can be cloned.

## Configuration

Runtime settings live in `config.yaml` (see `config.example.yaml`) and can also be updated from the **Configuration** page in the dashboard:

- `server`: `host`, `port`, `app_title`, `workers`
- `webhook`: `secret_token`, `allowed_events`, `allowed_repo_hosts`, `enable_local_simulator`, `listen_webhooks`, `listen_local_hooks`
- `ssh`: `private_key_path`, `known_hosts_path`, `strict_host_key_checking`, `clone_timeout_seconds`, `clone_depth`
- `pipeline`: `temp_base_dir`, `repo_config_filename` (`.gitlab-ci.yml`), `fallback_config_filenames`, `executor` (`shell`, `auto`, `docker`), `shell_isolation`, `gitlab_ci_local_bin`, `discover_subdirectories`, `only_changed_directories`, `subdir_cwd_mode`, `default_scripts`, `step_timeout_seconds`, `max_background_workers`, `secure_cleanup`
- `database`: SQLite (`sqlite_path`, `allowed_dir`, `wal_mode`), PostgreSQL, or MariaDB / MySQL connection settings
- `logging`: `log_file`, `level`, `max_bytes`, `backup_count`
- `auth`: session age, `allow_local_fallback`, and LDAP / Active Directory settings
- `branding`: `brand_name`, `logo_path`, `login_subtitle`

## Environment Variables

`foxpipe` supports environment-based overrides for secrets, encryption keys, network binding, reverse proxy headers, and database selection:

- `SESSION_SECRET_KEY`: Persistent HMAC signing key for dashboard sessions and CSRF tokens (generate with `openssl rand -hex 32`)
- `FOXPIPE_SECRETS_KEY`: Master key used to encrypt/decrypt stored pipeline secrets (auto-generated and stored if omitted)
- `GITLAB_WEBHOOK_SECRET`: Overrides `webhook.secret_token` in `config.yaml`
- `LDAP_BIND_PASSWORD`: Service account password referenced by `auth.ldap.bind_password_env`
- `RUNNER_DB_PASSWORD`: External database password referenced by `database.password_env`
- `RUNNER_DB_ENGINE`: Optional override for `database.engine` (`sqlite`, `postgresql`, `mariadb`)
- `RUNNER_DB_PATH`: Optional override for SQLite database path
- `PYTHON_HOST` / `RUNNER_HOST`: Bind host override (defaults to `server.host` in `config.yaml`)
- `PYTHON_PORT` / `RUNNER_PORT`: Bind port override (defaults to `server.port` in `config.yaml`)
- `FORWARDED_ALLOW_IPS`: Trusted reverse proxy IPs for `X-Forwarded-*` headers
- `RUNNER_CONFIG_PATH`: Custom path to `config.yaml` (must end in `.yaml` or `.yml`)

## Pipeline Configuration in Target Repositories

By default, `foxpipe` inspects the cloned repository for `.gitlab-ci.yml` and falls back to `.pipeline.yml`, `.gitlab-pipeline.yml`, or `pipeline.yml` (plus optional subdirectory discovery in monorepos). Pipelines are parsed and executed via `gitlab-ci-local`. If no pipeline file is found, `foxpipe` executes the `pipeline.default_scripts` configured in `config.yaml`.

### Minimal `.gitlab-ci.yml` example

```yaml
stages:
  - verify
  - test

verify_checkout:
  stage: verify
  script:
    - echo "Branch $CI_COMMIT_BRANCH ($CI_COMMIT_SHORT_SHA)"
    - echo "Changed files ($GITLAB_CHANGED_FILES_COUNT): $GITLAB_CHANGED_FILES"

unit_tests:
  stage: test
  script:
    - pytest -q
```

`foxpipe` also supports simple `steps:` lists in fallback YAML files:

```yaml
steps:
  - name: "Inspect workspace"
    command: "pwd && ls -la"

  - name: "Run tests"
    command: "pytest -q"
```

Every pipeline step receives standard `CI_*` variables (`CI_COMMIT_BRANCH`, `CI_COMMIT_TAG`, `CI_COMMIT_SHA`, `CI_PROJECT_PATH`, etc.), `GITLAB_*` metadata (`GITLAB_EVENT`, `GITLAB_CHANGED_FILES`, `GITLAB_USER_EMAIL`, merge request variables, and flattened `GITLAB_RAW_*` fields), plus any configured global and repository-scoped secrets and custom variables.

## Dashboard

The web UI provides:

- **Login & First-Run Setup** (`/login`): Local admin onboarding, local user login, or LDAP sign-in
- **Executions** (`/`, `/executions/{execution_id}`): Live status updates, step-by-step logs via SSE, log download, full reruns, and individual step actions (**Confirm**, **Cancel**, **Rerun**, **Set to OK**)
- **Repositories** (`/repositories`, `/repositories/{repo_id}`): High-level repository overview cards and detailed workspaces with File & Directory Explorer, Statistics, Webhooks, Users/RBAC, Config Overrides, Secrets & Variables, and Default Repository controls
- **Statistics** (`/statistics`): Execution throughput, pass/fail breakdown, and timing analytics
- **Webhook Debugger** (`/webhooks/debugger`): Inspect recent raw webhook payloads and download payload JSON
- **Configuration** (`/config`): Global settings, global secrets & custom variables, SSH key generation, local users, LDAP testing, database switching, and custom branding
- **Logs** (`/logs`): Live inspection of the rotating application logfile

## Run with Docker

You can run `foxpipe` in a self-contained container using the included `Dockerfile` and `docker-compose.yml`. The multi-stage image compiles the Tailwind CSS bundle, bundles `gitlab-ci-local`, `git`, `openssh-client`, and `rsync`, runs FastAPI on Python 3.11, and automatically seeds `config.yaml` from `config.example.yaml` on first start.

### Prerequisites

- Docker Engine (24+ recommended)
- Docker Compose v2 (`docker compose`)

### Option 1: Docker Compose (Recommended)

1. Clone the repository and create a `.env` file with persistent keys (and optional webhook/LDAP/DB secrets):

   ```bash
   git clone https://github.com/Kai78/foxpipe.git
   cd foxpipe

   cat <<EOF > .env
   FOXPIPE_PORT=8090
   SESSION_SECRET_KEY=$(openssl rand -hex 32)
   FOXPIPE_SECRETS_KEY=$(openssl rand -hex 32)
   # GITLAB_WEBHOOK_SECRET=replace-with-your-gitlab-webhook-secret
   # LDAP_BIND_PASSWORD=replace-with-ldap-password
   # RUNNER_DB_PASSWORD=replace-with-db-password
   EOF
   ```

2. Build and start the container in the background:

   ```bash
   docker compose up -d --build
   ```

3. Verify the container health and open the dashboard at `http://localhost:8090`:

   ```bash
   docker compose ps
   curl -fsS http://127.0.0.1:8090/api/health
   ```

#### Persistent Volumes

`docker-compose.yml` mounts local directories so state survives container rebuilds and upgrades:

- `./config` -> `/app/config` (`config.yaml`, via `RUNNER_CONFIG_PATH=/app/config/config.yaml`)
- `./data` -> `/app/data` (SQLite audit database and local simulator data)
- `./logs` -> `/app/logs` (rotating `foxpipe.log` files)
- `./keys` -> `/app/keys` (SSH private keys and `known_hosts`)
- `./branding` -> `/app/app/static/branding` (custom uploaded logos)

#### Common Docker Compose Commands

```bash
# Stream container logs
docker compose logs -f foxpipe

# Restart after editing ./config/config.yaml or .env
docker compose restart foxpipe

# Rebuild and update after pulling new changes
docker compose up -d --build

# Stop and remove the container (preserves local volume directories)
docker compose down
```

### Option 2: Standalone Docker

Build the image directly and run it with explicit volume mounts:

```bash
docker build -t foxpipe:latest .

mkdir -p config data logs keys branding

docker run -d \
  --name foxpipe \
  --restart unless-stopped \
  -p 8090:8090 \
  -e SESSION_SECRET_KEY="$(openssl rand -hex 32)" \
  -e FOXPIPE_SECRETS_KEY="$(openssl rand -hex 32)" \
  -e RUNNER_CONFIG_PATH=/app/config/config.yaml \
  -v "$(pwd)/config:/app/config" \
  -v "$(pwd)/data:/app/data" \
  -v "$(pwd)/logs:/app/logs" \
  -v "$(pwd)/keys:/app/keys" \
  -v "$(pwd)/branding:/app/app/static/branding" \
  foxpipe:latest
```

> **Note:** When running behind a TLS reverse proxy (Nginx, Traefik, or Caddy), scope `FORWARDED_ALLOW_IPS` to your proxy IP or subnet in `.env` or `docker-compose.yml` instead of `*`.

## Run as a Linux `systemd` Service

The repository also includes a Linux `systemd` deployment path under `deploy/` with an installation script (`deploy/install-systemd.sh`), example environment file (`deploy/runner.env.example`), service unit (`deploy/foxpipe.service`), and optional Nginx reverse proxy configuration (`deploy/nginx.foxpipe.conf.example`).

### Option 1: Automated installation

```bash
sudo bash deploy/install-systemd.sh
```

The installation script runs idempotently and creates the `foxpipe` system user, installs the application under `/opt/foxpipe`, preserves runtime data on upgrades, creates a Python virtual environment, installs dependencies, generates `/etc/foxpipe/runner.env` if needed, installs `foxpipe.service`, reloads `systemd`, enables the service, and starts or restarts it.

### Option 2: Manual `systemd` setup

```bash
npm install && npm run build

sudo useradd --system --home-dir /opt/foxpipe --shell /usr/sbin/nologin foxpipe
sudo mkdir -p /opt/foxpipe /etc/foxpipe
sudo cp -a . /opt/foxpipe/

sudo python3.11 -m venv /opt/foxpipe/.venv
sudo /opt/foxpipe/.venv/bin/pip install -r /opt/foxpipe/requirements.txt

sudo cp deploy/runner.env.example /etc/foxpipe/runner.env
sudo cp deploy/foxpipe.service /etc/systemd/system/foxpipe.service

sudo chown root:foxpipe /etc/foxpipe/runner.env
sudo chmod 0640 /etc/foxpipe/runner.env
sudo chown -R foxpipe:foxpipe /opt/foxpipe

sudo systemctl daemon-reload
sudo systemctl enable --now foxpipe.service
```

### Service management

```bash
sudo systemctl status foxpipe
sudo journalctl -u foxpipe -f
sudo systemctl restart foxpipe
curl -s http://127.0.0.1:8090/api/health
```

### Runtime paths

- Install dir: `/opt/foxpipe`
- Env file: `/etc/foxpipe/runner.env`
- Service name: `foxpipe`
- System user: `foxpipe`

### Reverse proxy

If you want HTTPS in front of the service, adapt `deploy/nginx.foxpipe.conf.example` and keep the Python service bound to `127.0.0.1`.

## Storage Backends

The audit repository supports SQLite, PostgreSQL, and MariaDB / MySQL backends. SQLite is suitable for smaller standalone setups, while PostgreSQL is typically the better choice for multi-user or longer-lived installations.

## API Overview

- `POST /webhook/gitlab` & `POST /api/webhook/gitlab` — Global GitLab webhook receiver
- `POST /webhook/gitlab/{repo_slug}` & `POST /api/webhook/gitlab/{repo_slug}` — Per-repository GitLab webhook receiver
- `POST /hooks/local` & `POST /hooks/local/{repo_slug}` (also `/api/hooks/local*`) — Local Git hook receivers
- `POST /api/webhook/simulate` — Trigger a simulated end-to-end local pipeline run (authenticated)
- `GET /api/executions` — List pipeline executions
- `GET /api/executions/{execution_id}` — Fetch execution details and step results
- `POST /api/executions/{execution_id}/rerun` — Re-run an execution
- `POST /api/executions/{execution_id}/steps/{step_index}/action` — Perform a step action (`confirm`, `cancel`, `rerun`, `set_ok`)
- `GET /api/executions/{execution_id}/stream` — Server-Sent Events stream for live logs
- `GET /api/repositories` & `GET /api/repositories/{repo_id}/tree` — Repository listing and tree browsing
- `GET /api/queue` & `GET /api/recent-activity` — Worker queue snapshot and activity feed
- `GET /api/health` — Health check endpoint

## Project Structure

```text
.
├── app/
├── deploy/
├── src/
├── tests/
├── .dockerignore
├── .env.example
├── Dockerfile
├── LICENSE
├── config.example.yaml
├── config.yaml
├── docker-compose.yml
├── package.json
├── pyproject.toml
├── requirements.txt
├── run.py
├── server.ts
└── vite.config.ts
```

## Security Notes

Before using `foxpipe` in production, set strong values for `SESSION_SECRET_KEY`, `FOXPIPE_SECRETS_KEY`, and your GitLab webhook secret token(s), restrict `webhook.allowed_repo_hosts`, review `ssh.strict_host_key_checking` and `keys/` permissions (`0700` dir, `0600` private key), configure TLS via a reverse proxy, scope `FORWARDED_ALLOW_IPS`, and verify file permissions on `config.yaml` and environment files.

## Typical Use Cases

`foxpipe` fits lightweight internal automation triggered by GitLab pushes, tags, or merge requests, local execution of repository-defined `.gitlab-ci.yml` validation jobs, webhook-driven operations tooling, and auditable replacement of ad-hoc shell automation.

## Contributing

Contributions are welcome. If you plan larger changes, open an issue first to discuss architecture, security, and operational impact.

## License

This project is licensed under the [MIT License](LICENSE).
